package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wollomatic/socket-proxy/internal/config"
	"github.com/wollomatic/socket-proxy/internal/docker/api/types/container"
	"github.com/wollomatic/socket-proxy/internal/docker/api/types/events"
	"github.com/wollomatic/socket-proxy/internal/docker/client"
)

// Unix socket paths are limited to about 107 bytes. A long TMPDIR (nix-shell, macOS) together
// with the names of the tests would exceed that, so use a short one.
func TestMain(m *testing.M) {
	if len(os.TempDir()) > 20 {
		if fi, err := os.Stat("/tmp"); err == nil && fi.IsDir() {
			_ = os.Setenv("TMPDIR", "/tmp") // t.TempDir removes what it creates
		}
	}
	os.Exit(m.Run())
}

func allowGET(id, name, rx string) config.AllowList {
	return config.AllowList{
		ID:              id,
		ContainerName:   name,
		AllowedRequests: map[string][]*regexp.Regexp{http.MethodGet: {regexp.MustCompile("^" + rx + "$")}},
	}
}

func unixClient(path string) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		},
	}}
}

func status(t *testing.T, c *http.Client, path string) int {
	t.Helper()
	resp, err := c.Get("http://x" + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func TestAllowListSockets(t *testing.T) {
	tmp := t.TempDir()
	dockerSock := filepath.Join(tmp, "docker.sock")
	l, err := net.Listen("unix", dockerSock)
	if err != nil {
		t.Fatal(err)
	}
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }))
	backend.Listener = l
	backend.Start()
	t.Cleanup(backend.Close)

	prevCfg, prevProxy := cfg, socketProxy
	t.Cleanup(func() { cfg, socketProxy = prevCfg, prevProxy })
	cfg = &config.Config{SocketPath: dockerSock}
	dummy, _ := url.Parse("http://localhost")
	socketProxy = httputil.NewSingleHostReverseProxy(dummy)
	tr := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return net.Dial("unix", dockerSock) }}
	socketProxy.Transport = tr
	t.Cleanup(tr.CloseIdleConnections)

	dir := filepath.Join(tmp, "sockets")
	ps := testAllowListSockets(dir, dockerSock, nil)
	t.Cleanup(ps.shutdown)

	if err := ps.ensure(allowGET("id-a", "traefik", "/containers/json")); err != nil {
		t.Fatal(err)
	}
	if err := ps.ensure(allowGET("id-b", "dozzle", "/info")); err != nil {
		t.Fatal(err)
	}
	a := unixClient(filepath.Join(dir, "traefik", "docker.sock"))
	b := unixClient(filepath.Join(dir, "dozzle", "docker.sock"))

	// each socket only serves its own container's allowlist
	if got := status(t, a, "/containers/json"); got != 200 {
		t.Errorf("traefik /containers/json = %d, want 200", got)
	}
	if got := status(t, a, "/info"); got != 403 {
		t.Errorf("traefik /info = %d, want 403", got)
	}
	if got := status(t, b, "/info"); got != 200 {
		t.Errorf("dozzle /info = %d, want 200", got)
	}
	if got := status(t, b, "/containers/json"); got != 403 {
		t.Errorf("dozzle /containers/json = %d, want 403", got)
	}

	// a label change (container recreated with the same name) takes effect on the same socket
	if err := ps.ensure(allowGET("id-a2", "traefik", "/info")); err != nil {
		t.Fatal(err)
	}
	if got := status(t, a, "/info"); got != 200 {
		t.Errorf("traefik /info after update = %d, want 200", got)
	}
	if got := status(t, a, "/containers/json"); got != 403 {
		t.Errorf("traefik /containers/json after update = %d, want 403", got)
	}

	// destroying the container removes the socket
	ps.removeByID("id-a2")
	if _, err := os.Lstat(filepath.Join(dir, "traefik", "docker.sock")); !os.IsNotExist(err) {
		t.Errorf("socket should be removed, got err=%v", err)
	}
	if got := status(t, b, "/info"); got != 200 {
		t.Errorf("dozzle unaffected by removal of traefik, got %d", got)
	}
}

func TestAllowListSocketsRejectsUnsafeNames(t *testing.T) {
	ps := testAllowListSockets(filepath.Join(t.TempDir(), "p"), "/nonexistent", nil)
	t.Cleanup(ps.shutdown)
	for _, name := range []string{"..", "../x", "a/b", ".hidden", "", "x"} {
		if err := ps.ensure(allowGET("id", name, "/info")); err == nil {
			t.Errorf("name %q should be rejected", name)
		}
	}
}

func TestAllowListSocketDoesNotRemoveReplacedSocket(t *testing.T) {
	tmp := t.TempDir()
	ps := testAllowListSockets(filepath.Join(tmp, "p"), "/nonexistent", nil)
	if err := ps.ensure(allowGET("id", "svc1", "/info")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(tmp, "p", "svc1", "docker.sock")
	// someone else (e.g. a newer proxy instance) replaces the socket file
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	defer l.Close()
	ps.shutdown()
	if _, err := os.Lstat(path); err != nil {
		t.Errorf("foreign socket must not be removed: %v", err)
	}
}

func TestAllowListSocketsRejectsTooLongPath(t *testing.T) {
	ps := testAllowListSockets("/tmp/"+strings.Repeat("d", 100), "/nonexistent", nil)
	t.Cleanup(ps.shutdown)
	if err := ps.ensure(allowGET("id", "svc1", "/info")); err == nil {
		t.Error("overlong socket path should be rejected with an error")
	}
}

// A labelled container that allows POST /containers/create but sets no bindmountfrom label
// must still be bound by the global -allowbindmountfrom restriction.
func TestAllowListSocketInheritsGlobalBindMountRestriction(t *testing.T) {
	tmp := t.TempDir()
	dockerSock := filepath.Join(tmp, "docker.sock")
	l, err := net.Listen("unix", dockerSock)
	if err != nil {
		t.Fatal(err)
	}
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("created")) }))
	backend.Listener = l
	backend.Start()
	t.Cleanup(backend.Close)

	prevCfg, prevProxy := cfg, socketProxy
	t.Cleanup(func() { cfg, socketProxy = prevCfg, prevProxy })
	cfg = &config.Config{SocketPath: dockerSock}
	dummy, _ := url.Parse("http://localhost")
	socketProxy = httputil.NewSingleHostReverseProxy(dummy)
	tr := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return net.Dial("unix", dockerSock) }}
	socketProxy.Transport = tr
	t.Cleanup(tr.CloseIdleConnections)

	dir := filepath.Join(tmp, "p")
	ps := testAllowListSockets(dir, dockerSock, []string{"/srv/data"})
	t.Cleanup(ps.shutdown)
	al := config.AllowList{ID: "id", ContainerName: "ci", AllowedRequests: map[string][]*regexp.Regexp{
		http.MethodPost: {regexp.MustCompile(`^/containers/create$`)},
	}}
	if err := ps.ensure(al); err != nil {
		t.Fatal(err)
	}
	c := unixClient(filepath.Join(dir, "ci", "docker.sock"))
	post := func(body string) int {
		resp, err := c.Post("http://x/containers/create", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if got := post(`{"HostConfig":{"Binds":["/:/host"]}}`); got != 403 {
		t.Errorf("bind of / must be blocked by the global restriction, got %d", got)
	}
	if got := post(`{"HostConfig":{"Binds":["/srv/data/x:/d"]}}`); got != 200 {
		t.Errorf("bind inside the allowed directory should pass, got %d", got)
	}
}

func TestAllowListSocketsRefuseUnsafeDirectories(t *testing.T) {
	tmp := t.TempDir()

	// base directory writable by others
	open := filepath.Join(tmp, "open")
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	ps := testAllowListSockets(open, "/nonexistent", nil)
	t.Cleanup(ps.shutdown)
	if err := ps.ensure(allowGET("id", "svc1", "/info")); err == nil {
		t.Error("group/world-writable base directory must be refused")
	}

	// a symlink planted in place of a container directory
	base := filepath.Join(tmp, "base")
	if err := os.Mkdir(base, 0o755); err != nil {
		t.Fatal(err)
	}
	elsewhere := filepath.Join(tmp, "elsewhere")
	if err := os.Mkdir(elsewhere, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(base, "svc1")); err != nil {
		t.Fatal(err)
	}
	ps2 := testAllowListSockets(base, "/nonexistent", nil)
	t.Cleanup(ps2.shutdown)
	if err := ps2.ensure(allowGET("id", "svc1", "/info")); err == nil {
		t.Error("symlinked container directory must be refused")
	}
	if _, err := os.Lstat(filepath.Join(elsewhere, "docker.sock")); err == nil {
		t.Error("no socket may be created through the symlink")
	}
}

// fakeDaemon serves just enough of the Docker API: ping, container list and an event stream.
type fakeDaemon struct {
	t             *testing.T
	sock          string
	mu            sync.Mutex
	containers    string
	eventConns    int
	endFirst      bool // end the first event stream when releaseFirst is closed, to simulate a broken connection
	releaseFirst  chan struct{}
	events        chan events.Message
	stallFullList bool   // if set, a list of all containers (no filter) never answers, as a hung Docker would
	listStatus    int    // if set, the container list fails with this HTTP status
	streams       int    // event streams that are open right now
	eventQuery    string // the filters the last event stream was opened with
}

func newFakeDaemon(t *testing.T, containers string) *fakeDaemon {
	t.Helper()
	d := &fakeDaemon{t: t, containers: containers, events: make(chan events.Message, 16), releaseFirst: make(chan struct{}), sock: filepath.Join(t.TempDir(), "fake.sock")}
	l, err := net.Listen("unix", d.sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(d.serve))
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)
	return d
}

func (d *fakeDaemon) serve(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasSuffix(r.URL.Path, "/_ping"):
		w.Header().Set("Api-Version", "1.50")
		_, _ = w.Write([]byte("OK"))
	case strings.HasSuffix(r.URL.Path, "/containers/json"):
		d.mu.Lock()
		status := d.listStatus
		d.mu.Unlock()
		if status != 0 {
			http.Error(w, "list failed", status)
			return
		}
		d.mu.Lock()
		stall := d.stallFullList && r.URL.Query().Get("filters") == ""
		d.mu.Unlock()
		if stall {
			<-r.Context().Done()
			return
		}
		if r.URL.Query().Get("all") != "1" {
			d.t.Errorf("stopped containers must be listed too (all=1), got %q", r.URL.RawQuery)
		}
		w.Header().Set("Content-Type", "application/json")
		d.mu.Lock()
		list := d.containers
		d.mu.Unlock()
		_, _ = w.Write([]byte(list))
	case strings.HasSuffix(r.URL.Path, "/events"):
		d.mu.Lock()
		d.eventConns++
		d.eventQuery = r.URL.Query().Get("filters")
		first := d.eventConns == 1
		d.streams++
		d.mu.Unlock()
		defer func() {
			d.mu.Lock()
			d.streams--
			d.mu.Unlock()
		}()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		if first && d.endFirst {
			select {
			case <-d.releaseFirst:
			case <-r.Context().Done():
			}
			return
		}
		for {
			select {
			case ev := <-d.events:
				_ = json.NewEncoder(w).Encode(ev)
				w.(http.Flusher).Flush()
			case <-r.Context().Done():
				return
			}
		}
	default:
		http.NotFound(w, r)
	}
}

func (d *fakeDaemon) setContainers(list string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.containers = list
}

func (d *fakeDaemon) emit(action events.Action, id string) {
	d.events <- events.Message{Type: "container", Action: action, Actor: events.Actor{ID: id}}
}

func (d *fakeDaemon) filtersOfLastStream() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.eventQuery
}

func (d *fakeDaemon) openStreams() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.streams
}

func (d *fakeDaemon) connections() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.eventConns
}

func (d *fakeDaemon) client() *client.Client {
	d.t.Helper()
	c, err := client.NewClientWithOpts(client.WithHost("unix://"+d.sock), client.WithAPIVersionNegotiation())
	if err != nil {
		d.t.Fatal(err)
	}
	d.t.Cleanup(func() { _ = c.Close() })
	return c
}

func fakeDocker(t *testing.T, containers string) (*client.Client, string) {
	t.Helper()
	d := newFakeDaemon(t, containers)
	return d.client(), d.sock
}

// waitFor polls until cond is true, because sockets are created and removed in the background.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func socketExists(base, name string) bool {
	fi, err := os.Lstat(filepath.Join(base, name, allowListSocketName))
	return err == nil && fi.Mode()&os.ModeSocket != 0
}

func TestReconcileAndSyncFailClosed(t *testing.T) {
	const list = `[
	 {"Id":"aaaa1111aaaa1111","Names":["/web"],"Labels":{"socket-proxy.allow.get":"/info"}},
	 {"Id":"bbbb2222bbbb2222","Names":["/bad"],"Labels":{"socket-proxy.allow.get":"("}},
	 {"Id":"cccc3333cccc3333","Names":["/plain"],"Labels":{"unrelated":"x"}}
	]`
	dc, _ := fakeDocker(t, list)
	base := filepath.Join(t.TempDir(), "p")
	ps := testAllowListSockets(base, "/unused", nil)
	t.Cleanup(ps.shutdown)

	// a socket for a container that no longer exists must be removed by reconcile
	if err := ps.ensure(allowGET("gone-id", "gone", "/info")); err != nil {
		t.Fatal(err)
	}
	if err := ps.reconcile(context.Background(), dc); err != nil {
		t.Fatal(err)
	}
	has := func(name string) bool {
		_, err := os.Lstat(filepath.Join(base, name, "docker.sock"))
		return err == nil
	}
	if !has("web") {
		t.Error("labelled container must get a socket")
	}
	if has("bad") {
		t.Error("container with invalid labels must not get a socket")
	}
	if has("plain") {
		t.Error("container without allow labels must not get a socket")
	}
	if has("gone") {
		t.Error("socket of a vanished container must be removed")
	}

	// a container whose labels turn invalid loses its socket (fail closed)
	if err := ps.ensure(allowGET("bbbb2222bbbb2222", "bad", "/info")); err != nil {
		t.Fatal(err)
	}
	if err := ps.syncContainer(context.Background(), dc, "bbbb2222bbbb2222"); err == nil {
		t.Error("invalid labels should be reported")
	}
	if has("bad") {
		t.Error("socket must be removed when labels are invalid")
	}
}

func TestContainerAllowListFromLabels(t *testing.T) {
	_, ok, err := config.ContainerAllowList(container.Summary{ID: "x", Names: []string{"/n"}, Labels: map[string]string{"foo": "bar"}})
	if err != nil || ok {
		t.Errorf("no allow labels: ok=%v err=%v, want ok=false", ok, err)
	}
	al, ok, err := config.ContainerAllowList(container.Summary{ID: "x", Names: []string{"/n"}, Labels: map[string]string{"socket-proxy.allow.get": "/info"}})
	if err != nil || !ok || al.ContainerName != "n" || len(al.AllowedRequests[http.MethodGet]) != 1 {
		t.Errorf("unexpected result: %+v ok=%v err=%v", al, ok, err)
	}
	if _, _, err := config.ContainerAllowList(container.Summary{ID: "x", Labels: map[string]string{"socket-proxy.allow.get": "("}}); err == nil {
		t.Error("invalid regex must be an error")
	}
}

// testAllowListSockets builds an allowListSockets the way main does, from a Config.
func testAllowListSockets(dir, dockerSocket string, defaultBindMounts []string) *allowListSockets {
	return newAllowListSockets(&config.Config{
		AllowListSocketDir:          dir,
		ProxySocketEndpointFileMode: 0o600,
		DockerRequestTimeout:        30,
		SocketPath:                  dockerSocket,
		AllowLists:                  &config.AllowListRegistry{Default: config.AllowList{AllowedBindMounts: defaultBindMounts}},
	})
}

func containerJSON(id, name, label string) string {
	return `{"Id":"` + id + `","Names":["/` + name + `"],"Labels":{"socket-proxy.allow.get":"` + label + `"}}`
}

// A new container that takes over a name must not inherit the socket, or give its allowlist to
// the previous container, which may still have the old directory mounted.
func TestEnsureNameTakeoverCutsOffOldDirectory(t *testing.T) {
	if _, err := os.Stat("/proc/self/fd"); err != nil {
		t.Skip("needs /proc to reach a deleted directory through an open descriptor")
	}
	base := filepath.Join(t.TempDir(), "p")
	ps := testAllowListSockets(base, "/nonexistent", nil)
	t.Cleanup(ps.shutdown)

	if err := ps.ensure(allowGET("old-id", "svc", "/containers/json")); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "svc")
	oldInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	mounted, err := os.Open(dir) // stands in for the old container's bind mount, which follows the directory
	if err != nil {
		t.Fatal(err)
	}
	defer mounted.Close()

	if err := ps.ensure(allowGET("new-id", "svc", "/info")); err != nil {
		t.Fatal(err)
	}
	newInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(oldInfo, newInfo) {
		t.Error("the new container must get a new directory, not the old one")
	}
	viaOldMount := filepath.Join("/proc/self/fd", strconv.Itoa(int(mounted.Fd())), allowListSocketName)
	if _, err := os.Lstat(viaOldMount); err == nil {
		t.Error("the new socket must not be reachable through the old directory")
	}
	if !socketExists(base, "svc") {
		t.Error("the new container must have a socket")
	}

	// the new socket serves only the new allowlist, and the old ID has no say any more
	c := unixClient(filepath.Join(base, "svc", allowListSocketName))
	if got := status(t, c, "/containers/json"); got != http.StatusForbidden {
		t.Errorf("old allowlist leaked to the new container: /containers/json = %d, want 403", got)
	}
	ps.removeByID("old-id")
	if !socketExists(base, "svc") {
		t.Error("destroying the old container must not remove the new container's socket")
	}
	ps.removeByID("new-id")
	if socketExists(base, "svc") {
		t.Error("destroying the new container must remove its socket")
	}
}

func TestEnsureCreatesSocketPrivately(t *testing.T) {
	base := filepath.Join(t.TempDir(), "p")
	ps := testAllowListSockets(base, "/nonexistent", nil)
	ps.fileMode = 0o640
	t.Cleanup(ps.shutdown)

	// a stale socket from a previous run is replaced
	stale := filepath.Join(base, "svc", allowListSocketName)
	if err := os.MkdirAll(filepath.Dir(stale), 0o755); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", stale)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = l.Close()

	if err := ps.ensure(allowGET("id", "svc", "/info")); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(stale)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o640 {
		t.Errorf("socket mode = %v, want a socket with 0640", fi.Mode())
	}
	if !os.SameFile(fi, ps.byName["svc"].info) {
		t.Error("the tracked identity must be the socket that is now in place")
	}
	if got := status(t, unixClient(stale), "/nothing"); got != http.StatusForbidden {
		t.Errorf("socket must serve requests, got %d", got)
	}

	// the private temporary directory is gone again
	entries, err := os.ReadDir(base)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if !slices.Equal(names, []string{ownerFilePrefix + "svc", "svc"}) {
		t.Errorf("only the container directory and the record of its owner may be left in the base directory, got %v", names)
	}
	if got, _ := readOwner(base, "svc"); got != "id" {
		t.Errorf("owner of the directory = %q, want %q", got, "id")
	}
}

// A symlink planted at the socket path must not be followed: its target stays untouched.
func TestEnsureRefusesSymlinkAtSocketPath(t *testing.T) {
	tmp := t.TempDir()
	base := filepath.Join(tmp, "p")
	ps := testAllowListSockets(base, "/nonexistent", nil)
	t.Cleanup(ps.shutdown)

	decoy := filepath.Join(tmp, "decoy")
	if err := os.WriteFile(decoy, []byte("x"), 0o644); err != nil { // #nosec G306 -- test fixture
		t.Fatal(err)
	}
	if err := os.Chmod(decoy, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(base, "svc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(decoy, filepath.Join(base, "svc", allowListSocketName)); err != nil {
		t.Fatal(err)
	}
	if err := ps.ensure(allowGET("id", "svc", "/info")); err == nil {
		t.Error("a symlink at the socket path must be refused")
	}
	if fi, err := os.Stat(decoy); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("the symlink target must not be touched: %v %v", fi, err)
	}
	if entries, _ := os.ReadDir(base); len(entries) != 1 {
		t.Errorf("no temporary directory may be left behind, got %v", entries)
	}
}

func TestCheckBaseDirOwnerAndParents(t *testing.T) {
	tmp := t.TempDir()
	mk := func(path string, mode os.FileMode) string {
		t.Helper()
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil { // bypass the umask
			t.Fatal(err)
		}
		return path
	}

	// a parent that others can write to could be renamed away and replaced
	open := mk(filepath.Join(tmp, "open"), 0o777)
	ps := testAllowListSockets(filepath.Join(open, "base"), "/nonexistent", nil)
	t.Cleanup(ps.shutdown)
	if err := ps.ensure(allowGET("id", "svc", "/info")); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Errorf("writable parent directory must be refused, got %v", err)
	}

	// a sticky parent (like /tmp) is fine
	sticky := mk(filepath.Join(tmp, "sticky"), 0o777|os.ModeSticky)
	ps2 := testAllowListSockets(filepath.Join(sticky, "base"), "/nonexistent", nil)
	t.Cleanup(ps2.shutdown)
	if err := ps2.ensure(allowGET("id", "svc", "/info")); err != nil {
		t.Errorf("sticky parent directory must be accepted: %v", err)
	}

	// but the socket directory itself must not be writable by others, sticky or not
	stickyBase := mk(filepath.Join(sticky, "open-base"), 0o777|os.ModeSticky)
	ps2b := testAllowListSockets(stickyBase, "/nonexistent", nil)
	t.Cleanup(ps2b.shutdown)
	if err := ps2b.ensure(allowGET("id", "svc", "/info")); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Errorf("a sticky world-writable socket directory must be refused, got %v", err)
	}

	// a symlink to a safe directory is fine, the resolved path is checked
	real := mk(filepath.Join(tmp, "real"), 0o755)
	link := filepath.Join(tmp, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	ps3 := testAllowListSockets(link, "/nonexistent", nil)
	t.Cleanup(ps3.shutdown)
	if err := ps3.ensure(allowGET("id", "svc", "/info")); err != nil {
		t.Errorf("symlinked base directory to a safe directory must be accepted: %v", err)
	}

	// a directory that belongs to someone else is refused even if it is not writable
	if os.Geteuid() == 0 {
		t.Skip("running as root: / belongs to us")
	}
	ps4 := testAllowListSockets("/", "/nonexistent", nil)
	t.Cleanup(ps4.shutdown)
	if err := ps4.ensure(allowGET("id", "svc", "/info")); err == nil || !strings.Contains(err.Error(), "owned by uid") {
		t.Errorf("directory owned by another user must be refused, got %v", err)
	}
}

// The event loop is what keeps sockets in sync with Docker while it runs.
func TestRunOnceFollowsDockerEvents(t *testing.T) {
	d := newFakeDaemon(t, "["+containerJSON("aaaa1111aaaa1111", "web", "/info")+"]")
	base := filepath.Join(t.TempDir(), "p")
	ps := testAllowListSockets(base, d.sock, nil)
	t.Cleanup(ps.shutdown)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- ps.runOnce(ctx) }()

	waitFor(t, "socket of the container that already existed", func() bool { return socketExists(base, "web") })

	// a container that starts later gets a socket
	d.setContainers("[" + containerJSON("aaaa1111aaaa1111", "web", "/info") + "," + containerJSON("bbbb2222bbbb2222", "api", "/version") + "]")
	d.emit(events.ActionStart, "bbbb2222bbbb2222")
	waitFor(t, "socket of the new container", func() bool { return socketExists(base, "api") })

	// an event about a container without labels creates nothing
	d.setContainers(`[{"Id":"cccc3333cccc3333","Names":["/plain"],"Labels":{}}]`)
	d.emit(events.ActionCreate, "cccc3333cccc3333")
	d.emit(events.ActionDestroy, "aaaa1111aaaa1111")
	waitFor(t, "socket of a destroyed container to be removed", func() bool { return !socketExists(base, "web") })
	if socketExists(base, "plain") {
		t.Error("a container without allow labels must not get a socket")
	}
	if !socketExists(base, "api") {
		t.Error("destroying one container must not affect the others")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("runOnce should end cleanly when its context is cancelled, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runOnce did not stop after the context was cancelled")
	}
}

// If the connection to Docker breaks, run reconnects and brings the sockets back in line
// with the containers that exist now, including removing the ones that vanished meanwhile.
func TestRunReconnectsAndReconciles(t *testing.T) {
	d := newFakeDaemon(t, "["+containerJSON("aaaa1111aaaa1111", "web", "/info")+"]")
	d.endFirst = true
	base := filepath.Join(t.TempDir(), "p")
	ps := testAllowListSockets(base, d.sock, nil)
	ps.retryInterval = 5 * time.Millisecond
	t.Cleanup(ps.shutdown)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel() // also when a polling assertion below fails, or the fake daemon's Close waits for the open event stream
	done := make(chan struct{})
	go func() { ps.run(ctx); close(done) }()

	waitFor(t, "initial socket", func() bool { return socketExists(base, "web") })
	// the container disappears, and only then does the event stream break
	d.setContainers("[]")
	close(d.releaseFirst)
	waitFor(t, "reconnect", func() bool { return d.connections() >= 2 })
	waitFor(t, "socket of the vanished container to be removed after reconnecting", func() bool { return !socketExists(base, "web") })

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("run did not stop after the context was cancelled")
	}
}

func TestEnsureRefusesAfterShutdown(t *testing.T) {
	base := filepath.Join(t.TempDir(), "p")
	ps := testAllowListSockets(base, "/nonexistent", nil)
	if err := ps.ensure(allowGET("id", "svc", "/info")); err != nil {
		t.Fatal(err)
	}
	ps.shutdown()
	if socketExists(base, "svc") {
		t.Error("shutdown must remove the sockets")
	}
	if err := ps.ensure(allowGET("id2", "other", "/info")); err == nil {
		t.Error("no socket may be created after shutdown")
	}
	if socketExists(base, "other") {
		t.Error("a socket was created after shutdown")
	}
}

// The same container seen again (for example on a restart event) keeps its socket and
// directory, and its allowlist is refreshed in place.
func TestEnsureSameContainerKeepsSocket(t *testing.T) {
	base := filepath.Join(t.TempDir(), "p")
	ps := testAllowListSockets(base, "/nonexistent", nil)
	t.Cleanup(ps.shutdown)

	if err := ps.ensure(allowGET("id", "svc", "/info")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(base, "svc", allowListSocketName)
	before, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := ps.ensure(allowGET("id", "svc", "/version")); err != nil {
		t.Fatal(err)
	}
	after, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Error("the same container must keep its socket")
	}
	c := unixClient(path)
	if got := status(t, c, "/info"); got != http.StatusForbidden {
		t.Errorf("refreshed allowlist must replace the old one: /info = %d, want 403", got)
	}
}

// If listing the containers fails after the event stream has been opened, runOnce must end that
// stream again. Otherwise every retry leaves a connection and a goroutine behind.
func TestRunOnceEndsEventStreamWhenListFails(t *testing.T) {
	d := newFakeDaemon(t, "[]")
	d.mu.Lock()
	d.listStatus = http.StatusInternalServerError
	d.mu.Unlock()
	ps := testAllowListSockets(filepath.Join(t.TempDir(), "p"), d.sock, nil)
	t.Cleanup(ps.shutdown)

	// a test-owned context that stays active: only runOnce itself may end the stream, and a
	// failing test still releases the fake daemon's handler
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ps.runOnce(ctx); err == nil {
		t.Fatal("runOnce should fail when the container list fails")
	}
	if d.connections() != 1 {
		t.Fatalf("the event stream must have been opened before the list failed, connections = %d", d.connections())
	}
	waitFor(t, "the event stream to be closed again", func() bool { return d.openStreams() == 0 })
}

// useBackend starts a fake Docker API on a unix socket and points the proxy at it.
func useBackend(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	dockerSock := filepath.Join(t.TempDir(), "docker.sock")
	l, err := net.Listen("unix", dockerSock)
	if err != nil {
		t.Fatal(err)
	}
	backend := httptest.NewUnstartedServer(h)
	backend.Listener = l
	backend.Start()
	t.Cleanup(backend.Close)

	prevCfg, prevProxy := cfg, socketProxy
	t.Cleanup(func() { cfg, socketProxy = prevCfg, prevProxy })
	cfg = &config.Config{SocketPath: dockerSock}
	dummy, _ := url.Parse("http://localhost")
	socketProxy = httputil.NewSingleHostReverseProxy(dummy)
	tr := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return net.Dial("unix", dockerSock) }}
	socketProxy.Transport = tr
	t.Cleanup(tr.CloseIdleConnections)
	return dockerSock
}

// Per-container sockets get the shutdown grace time like the main server: a request that is
// running can finish, and whatever is still running when the time is over is cut off.
func TestShutdownGraceTime(t *testing.T) {
	for _, tt := range []struct {
		name       string
		grace      time.Duration
		wantStatus int // 0: the request fails
	}{
		{name: "finishes", grace: 10 * time.Second, wantStatus: http.StatusOK},
		{name: "cut_off", grace: 100 * time.Millisecond, wantStatus: 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			started := make(chan struct{}, 1)
			release := make(chan struct{})
			var releaseOnce sync.Once
			releaseBackend := func() { releaseOnce.Do(func() { close(release) }) }
			dockerSock := useBackend(t, func(w http.ResponseWriter, r *http.Request) {
				started <- struct{}{}
				<-release
				_, _ = w.Write([]byte("ok"))
			})
			// registered after the backend, so it runs before the backend's Close, which waits for its handlers
			t.Cleanup(releaseBackend)
			base := filepath.Join(t.TempDir(), "p")
			ps := testAllowListSockets(base, dockerSock, nil)
			t.Cleanup(ps.shutdown)
			if err := ps.ensure(allowGET("id", "svc", "/slow")); err != nil {
				t.Fatal(err)
			}

			reqCtx, cancelReq := context.WithCancel(context.Background())
			defer cancelReq() // a failing assertion must not leave the request running
			result := make(chan int, 1)
			go func() {
				req, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://x/slow", nil)
				resp, err := unixClient(filepath.Join(base, "svc", allowListSocketName)).Do(req)
				if err != nil {
					result <- 0
					return
				}
				defer resp.Body.Close()
				_, _ = io.Copy(io.Discard, resp.Body)
				result <- resp.StatusCode
			}()
			select {
			case <-started:
			case got := <-result:
				t.Fatalf("the request ended with %d before it reached the backend", got)
			case <-time.After(5 * time.Second):
				t.Fatal("the request did not reach the backend")
			}

			ctx, cancel := context.WithTimeout(context.Background(), tt.grace)
			defer cancel()
			done := make(chan struct{})
			go func() { ps.shutdownGracefully(ctx); close(done) }()

			if tt.wantStatus == http.StatusOK {
				select {
				case <-done:
					t.Fatal("shutdown must wait for the running request")
				case <-time.After(200 * time.Millisecond):
				}
				releaseBackend()
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("shutdown did not finish")
			}
			select {
			case got := <-result:
				if got != tt.wantStatus {
					t.Errorf("status of the running request = %d, want %d", got, tt.wantStatus)
				}
			case <-time.After(5 * time.Second):
				t.Error("the running request neither finished nor was cut off")
			}
			if socketExists(base, "svc") {
				t.Error("the socket must be removed after shutdown")
			}
		})
	}
}

// The socket directory is resolved once. A symlink in the configured path that is pointed
// somewhere else later must not change which directory is used, or deleted.
func TestBaseDirIsResolvedOnce(t *testing.T) {
	tmp := t.TempDir()
	mk := func(path string) {
		t.Helper()
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	real1, real2 := filepath.Join(tmp, "real1"), filepath.Join(tmp, "real2")
	mk(real1)
	mk(filepath.Join(real2, "svc"))
	keep := filepath.Join(real2, "svc", "keep")
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(tmp, "link")
	if err := os.Symlink(real1, link); err != nil {
		t.Fatal(err)
	}
	ps := testAllowListSockets(link, "/nonexistent", nil)
	t.Cleanup(ps.shutdown)

	if err := ps.ensure(allowGET("old-id", "svc", "/info")); err != nil {
		t.Fatal(err)
	}
	if !socketExists(real1, "svc") {
		t.Fatal("the socket must be created in the directory the link pointed to")
	}

	// someone points the link at another directory
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real2, link); err != nil {
		t.Fatal(err)
	}
	// a takeover removes the old directory: it must be the one that was validated
	if err := ps.ensure(allowGET("new-id", "svc", "/info")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Errorf("a file in the retargeted directory was removed: %v", err)
	}
	if !socketExists(real1, "svc") || socketExists(real2, "svc") {
		t.Error("the sockets must stay in the directory that was validated")
	}
}

// containerNoLabels builds a container without allow labels for the fake daemon.
func containerNoLabels(id, name string) string {
	return `{"Id":"` + id + `","Names":["/` + name + `"],"Labels":{}}`
}

// reconcileAfterRestart starts a new allowListSockets on base, as after a restart of socket-proxy.
func reconcileAfterRestart(t *testing.T, d *fakeDaemon, base string) *allowListSockets {
	t.Helper()
	ps := testAllowListSockets(base, d.sock, nil)
	t.Cleanup(ps.shutdown)
	if err := ps.reconcile(context.Background(), d.client()); err != nil {
		t.Fatal(err)
	}
	return ps
}

// Across a restart of socket-proxy, the directory of a container stays, so that its consumer
// keeps working without being recreated.
func TestRestartKeepsDirectoryOfSameContainer(t *testing.T) {
	d := newFakeDaemon(t, "["+containerJSON("aaaa1111aaaa1111", "svc", "/info")+"]")
	base := filepath.Join(t.TempDir(), "p")
	first := reconcileAfterRestart(t, d, base)
	// A file in the directory shows whether the same directory is still used: a new directory
	// would be empty. Comparing inodes is not reliable, a new directory can get the number back.
	keep := filepath.Join(base, "svc", "keep")
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	first.shutdown()

	reconcileAfterRestart(t, d, base)
	if _, err := os.Stat(keep); err != nil {
		t.Errorf("the directory of the same container must survive a restart: %v", err)
	}
	if !socketExists(base, "svc") {
		t.Error("the socket must be back after the restart")
	}
}

// If the previous owner of a name is gone, nobody can still hold its directory, so the new
// container may simply use it, also when it was started while socket-proxy was not running.
func TestRestartKeepsDirectoryWhenPreviousOwnerIsGone(t *testing.T) {
	d := newFakeDaemon(t, "["+containerJSON("aaaa1111aaaa1111", "svc", "/info")+"]")
	base := filepath.Join(t.TempDir(), "p")
	first := reconcileAfterRestart(t, d, base)
	// A file in the directory shows whether the same directory is still used: a new directory
	// would be empty. Comparing inodes is not reliable, a new directory can get the number back.
	keep := filepath.Join(base, "svc", "keep")
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	first.shutdown()

	d.setContainers("[" + containerJSON("bbbb2222bbbb2222", "svc", "/version") + "]") // the old container was destroyed
	reconcileAfterRestart(t, d, base)
	if _, err := os.Stat(keep); err != nil {
		t.Errorf("the directory must be kept when the previous owner no longer exists: %v", err)
	}
	if got, _ := readOwner(base, "svc"); got != "bbbb2222bbbb2222" {
		t.Errorf("owner = %q, want the new container", got)
	}
}

// The previous owner (for example renamed) still exists and may still have the directory mounted.
// It must not be able to reach the socket of the container that took over the name.
func TestRestartReplacesDirectoryOfLivingPreviousOwner(t *testing.T) {
	if _, err := os.Stat("/proc/self/fd"); err != nil {
		t.Skip("needs /proc to reach a deleted directory through an open descriptor")
	}
	d := newFakeDaemon(t, "["+containerJSON("aaaa1111aaaa1111", "svc", "/info")+"]")
	base := filepath.Join(t.TempDir(), "p")
	first := reconcileAfterRestart(t, d, base)
	dir := filepath.Join(base, "svc")
	before, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	mounted, err := os.Open(dir) // stands in for the old container's bind mount, which follows the directory
	if err != nil {
		t.Fatal(err)
	}
	defer mounted.Close()
	first.shutdown()

	// while socket-proxy is down, the old container is renamed and a new one takes its name
	d.setContainers("[" + containerNoLabels("aaaa1111aaaa1111", "svc-old") + "," + containerJSON("bbbb2222bbbb2222", "svc", "/version") + "]")
	reconcileAfterRestart(t, d, base)

	after, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, after) {
		t.Error("the directory of a living previous owner must be replaced")
	}
	viaOldMount := filepath.Join("/proc/self/fd", strconv.Itoa(int(mounted.Fd())), allowListSocketName)
	if _, err := os.Lstat(viaOldMount); err == nil {
		t.Error("the new socket must not be reachable through the old directory")
	}
	if !socketExists(base, "svc") {
		t.Error("the new container must have a socket")
	}
	if got, _ := readOwner(base, "svc"); got != "bbbb2222bbbb2222" {
		t.Errorf("owner = %q, want the new container", got)
	}
}

// The default endpoint must not be replaceable by a per-container socket or directory.
func TestEnsureRefusesDirectoryContainingDefaultEndpoint(t *testing.T) {
	base := filepath.Join(t.TempDir(), "p")
	if err := os.MkdirAll(filepath.Join(base, "web"), 0o755); err != nil {
		t.Fatal(err)
	}
	ps := testAllowListSockets(base, "/nonexistent", nil)
	ps.reserved = filepath.Join(base, "web", allowListSocketName)
	t.Cleanup(ps.shutdown)
	if err := ps.ensure(allowGET("id", "web", "/info")); err == nil || !strings.Contains(err.Error(), "inside") {
		t.Fatalf("want an error about the default socket being inside the directory, got %v", err)
	}
}

// An owner record that exists but cannot be read is not the same as no record.
func TestEnsureUnreadableOwnerRecordBlocksPublishing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read any file")
	}
	base := filepath.Join(t.TempDir(), "p")
	ps := testAllowListSockets(base, "/nonexistent", nil)
	t.Cleanup(ps.shutdown)
	if err := ps.ensure(allowGET("id", "svc", "/info")); err != nil {
		t.Fatal(err)
	}
	ps.remove("svc")
	rec := ownerFile(base, "svc")
	if err := os.Chmod(rec, 0); err != nil {
		t.Fatal(err)
	}
	if err := ps.ensure(allowGET("other", "svc", "/info")); err == nil {
		t.Fatal("an unreadable owner record must not allow the directory to be reused")
	}
	if socketExists(base, "svc") {
		t.Error("nothing may be published while ownership cannot be checked")
	}
	if err := os.Chmod(rec, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The owner check also applies when the first sight of a name is a Docker event, not a reconcile.
func TestEnsureCheckedReplacesDirectoryOfLivingPreviousOwner(t *testing.T) {
	base := filepath.Join(t.TempDir(), "p")
	ps := testAllowListSockets(base, "/nonexistent", nil)
	if err := ps.ensure(allowGET("old", "svc", "/info")); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(base, "svc", "keep")
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	ps.shutdown()

	ps2 := testAllowListSockets(base, "/nonexistent", nil) // a restarted proxy has an empty registry
	t.Cleanup(ps2.shutdown)
	failing := func(string) (bool, error) { return false, errors.New("docker down") }
	if err := ps2.ensureChecked(allowGET("new", "svc", "/info"), failing); err == nil {
		t.Fatal("when the previous owner cannot be looked up, nothing may be published")
	}
	if _, err := os.Stat(keep); err != nil || socketExists(base, "svc") {
		t.Fatal("a failed lookup must leave the directory alone and publish nothing")
	}
	living := func(string) (bool, error) { return true, nil }
	if err := ps2.ensureChecked(allowGET("new", "svc", "/info"), living); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keep); err == nil {
		t.Error("the directory of a living previous owner must be replaced")
	}
}

// Removing a socket, also because the container was destroyed, leaves the directory and the
// record of its owner alone: a replacement may be mounting it right now. sweep cleans up later.
func TestRemoveKeepsDirectoryAndOwnerRecord(t *testing.T) {
	base := filepath.Join(t.TempDir(), "p")
	ps := testAllowListSockets(base, "/nonexistent", nil)
	t.Cleanup(ps.shutdown)
	if err := ps.ensure(allowGET("a", "svc", "/info")); err != nil {
		t.Fatal(err)
	}
	ps.removeByID("a")
	if socketExists(base, "svc") {
		t.Fatal("the socket must go")
	}
	if got, _ := readOwner(base, "svc"); got != "a" {
		t.Fatalf("owner record = %q, want it kept", got)
	}
	if _, err := os.Stat(filepath.Join(base, "svc")); err != nil {
		t.Fatalf("the directory must stay: %v", err)
	}
}

// If the old directory cannot be removed, the takeover stays pending and nothing is published.
func TestEnsureTakeoverRetriesAfterFailedRemoval(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	base := filepath.Join(t.TempDir(), "p")
	ps := testAllowListSockets(base, "/nonexistent", nil)
	t.Cleanup(ps.shutdown)
	if err := ps.ensure(allowGET("a", "svc", "/info")); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "svc")
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sub, 0o500); err != nil { // its entries cannot be removed
		t.Fatal(err)
	}
	defer os.Chmod(sub, 0o700)
	for i := 0; i < 2; i++ { // the second attempt must not skip the takeover
		if err := ps.ensure(allowGET("b", "svc", "/version")); err == nil {
			t.Fatalf("attempt %d: takeover must fail while the old directory cannot be removed", i+1)
		}
		if socketExists(base, "svc") {
			t.Fatalf("attempt %d: nothing may be published in the old directory", i+1)
		}
	}
	if err := os.Chmod(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ps.ensure(allowGET("b", "svc", "/version")); err != nil {
		t.Fatalf("takeover must succeed once the directory can be removed: %v", err)
	}
}

// A socket that could not be refreshed must not stay missing until Docker happens to send
// another event: reconcile reports it so that run tries again.
func TestReconcileReportsTransientFailures(t *testing.T) {
	d := newFakeDaemon(t, "["+containerJSON("aaaa1111aaaa1111", "svc", "/info")+","+containerJSON("bbbb2222bbbb2222", "x", "/info")+"]")
	base := filepath.Join(t.TempDir(), "p")
	if err := os.MkdirAll(base, 0o777); err != nil { // writable by others: refused, but fixable
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0o777); err != nil {
		t.Fatal(err)
	}
	ps := testAllowListSockets(base, d.sock, nil)
	t.Cleanup(ps.shutdown)
	err := ps.reconcile(context.Background(), d.client())
	if err == nil || isPermanent(err) {
		t.Fatalf("a refused directory is worth retrying, got %v", err)
	}
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ps.reconcile(context.Background(), d.client()); err != nil {
		t.Fatal(err)
	}
	if !socketExists(base, "svc") {
		t.Error("the socket must exist once the problem is fixed")
	}
}

// A container name that cannot be a directory name will never work, so it is not retried.
func TestReconcileDoesNotRetryPermanentFailures(t *testing.T) {
	d := newFakeDaemon(t, `[{"Id":"aaaa1111aaaa1111","Names":["/a/b"],"Labels":{"socket-proxy.allow.get":"/info"}}]`)
	ps := testAllowListSockets(filepath.Join(t.TempDir(), "p"), d.sock, nil)
	t.Cleanup(ps.shutdown)
	if err := ps.reconcile(context.Background(), d.client()); err != nil {
		t.Fatalf("a permanent problem must not make reconcile fail: %v", err)
	}
}

// If the socket file is removed behind our back, the next sighting of the container creates it again.
func TestEnsureRecreatesVanishedSocket(t *testing.T) {
	base := filepath.Join(t.TempDir(), "p")
	ps := testAllowListSockets(base, "/nonexistent", nil)
	t.Cleanup(ps.shutdown)
	if err := ps.ensure(allowGET("id", "svc", "/info")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(base, "svc", allowListSocketName)); err != nil {
		t.Fatal(err)
	}
	if err := ps.ensure(allowGET("id", "svc", "/info")); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("unix", filepath.Join(base, "svc", allowListSocketName))
	if err != nil {
		t.Fatalf("the recreated socket must accept connections: %v", err)
	}
	_ = c.Close()
}

// When a container is renamed, its socket moves to the new name. The old directory stays,
// because the container may still have it mounted.
func TestEnsureFollowsRename(t *testing.T) {
	base := filepath.Join(t.TempDir(), "p")
	ps := testAllowListSockets(base, "/nonexistent", nil)
	t.Cleanup(ps.shutdown)
	if err := ps.ensure(allowGET("id", "old-name", "/info")); err != nil {
		t.Fatal(err)
	}
	if err := ps.ensure(allowGET("id", "new-name", "/info")); err != nil {
		t.Fatal(err)
	}
	if socketExists(base, "old-name") {
		t.Error("the socket under the old name must be closed")
	}
	if !socketExists(base, "new-name") {
		t.Error("the container needs a socket under its new name")
	}
	if got, _ := readOwner(base, "old-name"); got != "id" {
		t.Errorf("owner record of the old directory = %q, want it kept", got)
	}
	ps.removeByID("id")
	if socketExists(base, "new-name") {
		t.Error("destroying the container must remove its socket")
	}
}

// Docker follows rename events: the socket appears under the new name without a restart.
func TestRunOnceFollowsRename(t *testing.T) {
	d := newFakeDaemon(t, "["+containerJSON("aaaa1111aaaa1111", "web", "/info")+"]")
	base := filepath.Join(t.TempDir(), "p")
	ps := testAllowListSockets(base, d.sock, nil)
	t.Cleanup(ps.shutdown)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = ps.runOnce(ctx) }()
	waitFor(t, "socket", func() bool { return socketExists(base, "web") })

	d.setContainers("[" + containerJSON("aaaa1111aaaa1111", "web2", "/info") + "]")
	d.emit(events.ActionRename, "aaaa1111aaaa1111")
	waitFor(t, "socket under the new name", func() bool { return socketExists(base, "web2") && !socketExists(base, "web") })
	var query map[string]map[string]bool // the Docker filter encoding: name -> value -> true
	if err := json.Unmarshal([]byte(d.filtersOfLastStream()), &query); err != nil {
		t.Fatalf("cannot decode the event filters %q: %v", d.filtersOfLastStream(), err)
	}
	for _, action := range []string{"create", "start", "restart", "rename", "destroy"} {
		if !query["event"][action] {
			t.Errorf("the event stream must ask for %q events, filters: %s", action, d.filtersOfLastStream())
		}
	}
}

// An empty directory that we cannot write to (Docker created it as root when a container started
// before socket-proxy did) is replaced. One with something in it is not.
func TestEnsureReplacesEmptyUnwritableDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write anywhere")
	}
	base := filepath.Join(t.TempDir(), "p")
	ps := testAllowListSockets(base, "/nonexistent", nil)
	t.Cleanup(ps.shutdown)
	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(base, "svc"), 0o500); err != nil {
		t.Fatal(err)
	}
	if err := ps.ensure(allowGET("id", "svc", "/info")); err != nil {
		t.Fatalf("an empty unwritable directory must be replaced: %v", err)
	}
	if !socketExists(base, "svc") {
		t.Error("the socket must exist")
	}

	if err := os.MkdirAll(filepath.Join(base, "full", "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(base, "full"), 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(filepath.Join(base, "full"), 0o700)
	if err := ps.ensure(allowGET("id2", "full", "/info")); err == nil {
		t.Error("a directory with something in it must not be replaced")
	}
	if _, err := os.Stat(filepath.Join(base, "full", "x")); err != nil {
		t.Error("its content must be untouched")
	}
}

func containerSummary(id, name string) container.Summary {
	return container.Summary{ID: id, Names: []string{"/" + name}}
}

// Directories that socket-proxy handed out to containers that are gone are cleaned up. Nothing
// else is touched.
func TestSweep(t *testing.T) {
	base := filepath.Join(t.TempDir(), "p")
	ps := testAllowListSockets(base, "/nonexistent", nil)
	t.Cleanup(ps.shutdown)
	for _, c := range []struct{ id, name string }{{"dead", "gone"}, {"alive", "kept"}, {"dead2", "reused"}, {"dead3", "notempty"}} {
		if err := ps.ensure(allowGET(c.id, c.name, "/info")); err != nil {
			t.Fatal(err)
		}
		ps.removeByID(c.id) // as if destroyed: the socket goes, directory and record stay
	}
	if err := ps.ensure(allowGET("alive", "kept", "/info")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "notempty", "precious"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(base, "mine"), 0o755); err != nil { // made by the administrator, no record
		t.Fatal(err)
	}
	// a living container that was renamed: it may still have its old directory mounted
	if err := ps.ensure(allowGET("renamed", "before", "/info")); err != nil {
		t.Fatal(err)
	}
	if err := ps.ensure(allowGET("renamed", "after", "/info")); err != nil {
		t.Fatal(err)
	}

	ps.sweep([]container.Summary{containerSummary("alive", "kept"), containerSummary("other", "reused"), containerSummary("renamed", "after")})

	exists := func(p string) bool { _, err := os.Stat(filepath.Join(base, p)); return err == nil }
	if exists("gone") || exists(".owner.gone") {
		t.Error("the directory and record of a destroyed container must be removed")
	}
	if !exists("kept") || !exists(".owner.kept") {
		t.Error("a living container's directory must stay")
	}
	if !exists("reused") || !exists(".owner.reused") {
		t.Error("a directory whose name is used by another container must stay")
	}
	if !exists("before") || !exists(".owner.before") {
		t.Error("the old directory of a living, renamed container must stay")
	}
	if !exists("notempty/precious") {
		t.Error("a directory with other content must never be deleted")
	}
	if !exists("mine") {
		t.Error("a directory without an owner record must never be touched")
	}
}

func TestValidateRefusesUnsafeDirectory(t *testing.T) {
	base := filepath.Join(t.TempDir(), "p")
	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0o777); err != nil {
		t.Fatal(err)
	}
	ps := testAllowListSockets(base, "/nonexistent", nil)
	t.Cleanup(ps.shutdown)
	if err := ps.validate(); err == nil {
		t.Error("an unsafe directory must be refused at startup")
	}
}

// A container that is renamed while socket-proxy runs loses the socket under its old name when it
// is reconciled, but it may still have that directory mounted. A container that then takes the old
// name must not be given that directory.
func TestReconcilePruneKeepsOwnerRecordOfRenamedContainer(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("not needed as root")
	}
	d := newFakeDaemon(t, "["+containerJSON("aaaa1111aaaa1111", "svc", "/info")+"]")
	base := filepath.Join(t.TempDir(), "p")
	ps := testAllowListSockets(base, d.sock, nil)
	t.Cleanup(ps.shutdown)
	reconcile := func() {
		t.Helper()
		if err := ps.reconcile(context.Background(), d.client()); err != nil {
			t.Fatal(err)
		}
	}
	reconcile()
	keep := filepath.Join(base, "svc", "keep")
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	d.setContainers("[" + containerJSON("aaaa1111aaaa1111", "svc-old", "/info") + "]") // renamed
	reconcile()
	if socketExists(base, "svc") {
		t.Fatal("the socket under the old name must go")
	}
	if got, _ := readOwner(base, "svc"); got != "aaaa1111aaaa1111" {
		t.Fatalf("owner record = %q, want it kept while the container still exists", got)
	}

	d.setContainers("[" + containerJSON("aaaa1111aaaa1111", "svc-old", "/info") + "," + containerJSON("bbbb2222bbbb2222", "svc", "/version") + "]")
	reconcile()
	if _, err := os.Stat(keep); err == nil {
		t.Error("the new container must not get the directory that the renamed container may still have mounted")
	}
}

// When the previous container of a name is gone, a new container may have mounted the directory
// already, so the directory is kept; only the socket and the owner change.
func TestEnsureTakeoverKeepsDirectoryOfRemovedContainer(t *testing.T) {
	base := filepath.Join(t.TempDir(), "p")
	ps := testAllowListSockets(base, "/nonexistent", nil)
	t.Cleanup(ps.shutdown)
	if err := ps.ensure(allowGET("old-id", "svc", "/containers/json")); err != nil {
		t.Fatal(err)
	}
	oldInfo, err := os.Stat(filepath.Join(base, "svc"))
	if err != nil {
		t.Fatal(err)
	}
	gone := func(string) (bool, error) { return false, nil }
	if err := ps.ensureChecked(allowGET("new-id", "svc", "/info"), gone); err != nil {
		t.Fatal(err)
	}
	newInfo, err := os.Stat(filepath.Join(base, "svc"))
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(oldInfo, newInfo) {
		t.Error("the directory must be kept when the previous container is gone")
	}
	if !socketExists(base, "svc") {
		t.Error("the new container must have a socket")
	}
}

// A relative default endpoint inside the managed directory is refused, like an absolute one.
func TestCheckReservedRelativeEndpoint(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	ps := testAllowListSockets(filepath.Join(dir, "sockets"), "/nonexistent", nil)
	ps.reserved = "sockets/default.sock"
	if err := ps.checkReserved(filepath.Join(dir, "sockets")); err == nil {
		t.Error("a relative endpoint inside the directory must be refused")
	}
}

func TestReadAndRestoreBodyLimit(t *testing.T) {
	big := strings.NewReader(strings.Repeat("a", int(maxInspectedBodySize)+1))
	r := httptest.NewRequest(http.MethodPost, "/containers/create", big)
	if _, err := readAndRestoreBody(r); !errors.Is(err, errBodyTooLarge) {
		t.Errorf("want errBodyTooLarge, got %v", err)
	}
	r = httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader("{}"))
	if body, err := readAndRestoreBody(r); err != nil || string(body) != "{}" {
		t.Errorf("small body: %q, %v", body, err)
	}
}

// A Docker that stops answering a periodic list must not stall the event loop: the request is
// abandoned after the timeout and later events are still handled.
func TestSweepTimeoutDoesNotBlockEvents(t *testing.T) {
	d := newFakeDaemon(t, "["+containerJSON("aaaa1111aaaa1111", "web", "/info")+"]")
	base := filepath.Join(t.TempDir(), "p")
	ps := testAllowListSockets(base, d.sock, nil)
	ps.sweepInterval = 50 * time.Millisecond
	ps.requestTimeout = 200 * time.Millisecond
	t.Cleanup(ps.shutdown)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = ps.runOnce(ctx) }()
	waitFor(t, "socket", func() bool { return socketExists(base, "web") })

	d.mu.Lock()
	d.stallFullList = true
	d.mu.Unlock()
	time.Sleep(150 * time.Millisecond) // a sweep is now waiting for the daemon

	d.setContainers("[" + containerJSON("aaaa1111aaaa1111", "web2", "/info") + "]")
	d.emit(events.ActionRename, "aaaa1111aaaa1111")
	waitFor(t, "rename to be handled after the stalled sweep timed out", func() bool { return socketExists(base, "web2") })
}
