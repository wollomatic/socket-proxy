package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/wollomatic/socket-proxy/internal/config"
	"github.com/wollomatic/socket-proxy/internal/docker/api/types/container"
	"github.com/wollomatic/socket-proxy/internal/docker/api/types/events"
	"github.com/wollomatic/socket-proxy/internal/docker/api/types/filters"
	"github.com/wollomatic/socket-proxy/internal/docker/client"
)

const (
	allowListSocketName          = "docker.sock"
	allowListSocketRetryInterval = 2 * time.Second
	maxUnixSocketPath            = 107 // sun_path is 108 bytes including the trailing NUL on Linux
	tempDirPrefix                = ".s"
	tempDirMaxLen                = len(tempDirPrefix) + 10 // os.MkdirTemp appends a random decimal number (up to 10 digits)
)

// Docker's own rule for container names. It also makes the name safe to use as a directory name.
var containerNameRegexp = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]+$`)

// allowListSocket is one unix socket that serves exactly one container's allowlist.
// Identity is the socket path: a client can only use the socket it can reach in the filesystem.
type allowListSocket struct {
	id       string // container ID
	path     string
	listener net.Listener
	info     os.FileInfo // identity of the socket file we created
	srv      *http.Server

	mutex     sync.RWMutex
	allowList config.AllowList
}

func (p *allowListSocket) current() config.AllowList {
	p.mutex.RLock()
	defer p.mutex.RUnlock()
	return p.allowList
}

func (p *allowListSocket) set(allowList config.AllowList) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.allowList = allowList
}

// allowListSockets keeps one allowListSocket per container that has socket-proxy allow labels.
type allowListSockets struct {
	dir               string
	fileMode          os.FileMode
	socket            string // upstream Docker socket
	logJSON           bool
	defaultBindMounts []string      // global -allowbindmountfrom, inherited by sockets whose labels set none
	retryInterval     time.Duration // wait before reconnecting to Docker after an error

	mutex   sync.Mutex
	byName  map[string]*allowListSocket
	stopped bool
}

func newAllowListSockets(cfg *config.Config) *allowListSockets {
	return &allowListSockets{
		dir:               cfg.AllowListSocketDir,
		fileMode:          cfg.ProxySocketEndpointFileMode,
		socket:            cfg.SocketPath,
		logJSON:           cfg.LogJSON,
		defaultBindMounts: cfg.AllowLists.Default.AllowedBindMounts,
		retryInterval:     allowListSocketRetryInterval,
		byName:            make(map[string]*allowListSocket),
	}
}

// run keeps the sockets in sync with Docker until ctx is cancelled.
// If the Docker event stream breaks, it reconciles again after reconnecting.
func (ps *allowListSockets) run(ctx context.Context) {
	for ctx.Err() == nil {
		if err := ps.runOnce(ctx); err != nil && ctx.Err() == nil {
			slog.Error("allowlist sockets: sync with Docker failed, retrying", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(ps.retryInterval):
		}
	}
}

func (ps *allowListSockets) runOnce(ctx context.Context) error {
	dockerClient, err := client.NewClientWithOpts(
		client.WithHost("unix://"+ps.socket),
		client.WithAPIVersionNegotiation(),
	)
	if err != nil {
		return err
	}
	defer func() { _ = dockerClient.Close() }()

	// subscribe first so that no event is lost between listing and subscribing
	filter := filters.NewArgs()
	filter.Add("type", "container")
	for _, action := range []string{"create", "start", "restart", "destroy"} {
		filter.Add("event", action)
	}
	eventsChan, errChan := dockerClient.Events(ctx, events.ListOptions{Filters: filter})

	if err := ps.reconcile(ctx, dockerClient); err != nil {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case event, ok := <-eventsChan:
			if !ok {
				return errors.New("Docker event stream closed")
			}
			switch event.Action {
			case "destroy":
				ps.removeByID(event.Actor.ID)
			default:
				if err := ps.syncContainer(ctx, dockerClient, event.Actor.ID); err != nil {
					slog.Warn("allowlist sockets: cannot update container", "id", shortID(event.Actor.ID), "error", err)
				}
			}
		case err := <-errChan:
			if err != nil {
				return err
			}
		}
	}
}

// reconcile creates sockets for all existing containers with allow labels and removes the others.
func (ps *allowListSockets) reconcile(ctx context.Context, dockerClient *client.Client) error {
	containers, err := dockerClient.ContainerList(ctx, container.ListOptions{All: true})
	if err != nil {
		return err
	}
	seen := make(map[string]bool)
	for _, cntr := range containers {
		allowList, ok, err := config.ContainerAllowList(cntr)
		if err != nil {
			slog.Warn("allowlist sockets: ignoring container with invalid labels", "id", shortID(cntr.ID), "error", err)
			continue
		}
		if !ok {
			continue
		}
		if err := ps.ensure(allowList); err != nil {
			slog.Warn("allowlist sockets: cannot create socket", "container", allowList.ContainerName, "error", err)
			continue
		}
		seen[allowList.ContainerName] = true
	}
	ps.mutex.Lock()
	var stale []string
	for name := range ps.byName {
		if !seen[name] {
			stale = append(stale, name)
		}
	}
	ps.mutex.Unlock()
	for _, name := range stale {
		ps.remove(name)
	}
	return nil
}

func (ps *allowListSockets) syncContainer(ctx context.Context, dockerClient *client.Client, id string) error {
	filter := filters.NewArgs()
	filter.Add("id", id)
	containers, err := dockerClient.ContainerList(ctx, container.ListOptions{All: true, Filters: filter})
	if err != nil {
		return err
	}
	// use only the container this event is about, whatever else the daemon returned
	idx := slices.IndexFunc(containers, func(c container.Summary) bool { return c.ID == id })
	if idx < 0 {
		ps.removeByID(id)
		return nil
	}
	allowList, ok, err := config.ContainerAllowList(containers[idx])
	if err != nil {
		ps.removeByID(id) // fail closed: invalid labels mean no access
		return err
	}
	if !ok {
		ps.removeByID(id)
		return nil
	}
	return ps.ensure(allowList)
}

// ensure makes sure a socket for the container exists and serves the given allowlist.
func (ps *allowListSockets) ensure(allowList config.AllowList) error {
	name := allowList.ContainerName
	if len(allowList.AllowedBindMounts) == 0 {
		// no bindmountfrom label: keep the global restriction instead of silently allowing every bind mount
		allowList.AllowedBindMounts = ps.defaultBindMounts
	}
	if !containerNameRegexp.MatchString(name) {
		return fmt.Errorf("container name %q cannot be used as a directory name", name)
	}

	ps.mutex.Lock()
	defer ps.mutex.Unlock()
	if ps.stopped {
		return errors.New("shutting down")
	}
	if existing, ok := ps.byName[name]; ok {
		if existing.id == allowList.ID {
			existing.set(allowList)
			return nil
		}
		// A different container took over this name. Never hand its allowlist to the old
		// container, which may still have this directory mounted: remove the socket and the
		// directory itself. A bind mount follows the directory, not its path, so the old
		// container is left with a deleted, empty directory and the new one gets a fresh one.
		delete(ps.byName, name)
		existing.close()
		if err := os.RemoveAll(filepath.Join(ps.dir, name)); err != nil {
			return fmt.Errorf("cannot replace the directory of the previous container named %q: %w", name, err)
		}
		slog.Info("allowlist socket replaced, a new container took the name", "container", name)
	}

	if err := ps.checkBaseDir(); err != nil {
		return err
	}
	dir := filepath.Join(ps.dir, name)
	path := filepath.Join(dir, allowListSocketName)
	// the socket is first created at a temporary path, so check that one as well
	tempPath := filepath.Join(ps.dir, strings.Repeat("t", tempDirMaxLen), allowListSocketName)
	for _, candidate := range []string{path, tempPath} {
		if n := len(candidate); n > maxUnixSocketPath {
			return fmt.Errorf("socket path is too long for a unix socket (%d > %d bytes): %s; use a shorter -allowlistsocketdir", n, maxUnixSocketPath, candidate)
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- the directory is only a mount point; access is decided by who mounts it
		return err
	}
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() { // Lstat: a symlink in place of the directory is refused
		return fmt.Errorf("%s must be a real directory, not a symlink or file", dir)
	}
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%s exists and is not a socket", path)
	}

	// The container's directory may be writable by the container itself, and chmod follows
	// symlinks. So create and chmod the socket in a private directory that only we can
	// reach, then move it into place; rename does not follow symlinks and replaces a stale
	// socket atomically.
	tempDir, err := os.MkdirTemp(ps.dir, tempDirPrefix)
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tempDir) }()
	tempSocket := filepath.Join(tempDir, allowListSocketName)
	l, err := net.Listen("unix", tempSocket)
	if err != nil {
		return err
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false) // we remove the file ourselves, and only if it is still ours
	if err := os.Chmod(tempSocket, ps.fileMode); err != nil {
		_ = l.Close()
		return err
	}
	info, err := os.Lstat(tempSocket) // a rename keeps the inode, so this stays the identity of the socket
	if err != nil {
		_ = l.Close()
		return err
	}
	if err := os.Rename(tempSocket, path); err != nil {
		_ = l.Close()
		if errors.Is(err, os.ErrPermission) {
			// Docker creates a missing bind mount source directory itself, as root, before we see the container.
			return fmt.Errorf("%w (%s is not writable by this user: create it beforehand and let socket-proxy own it, or run socket-proxy as the user Docker creates mount sources with)", err, dir)
		}
		return err
	}

	p := &allowListSocket{id: allowList.ID, path: path, listener: l, info: info, allowList: allowList}
	p.srv = &http.Server{ // #nosec G112 -- intentionally do not time out the client
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			serveWithAllowList(w, r, p.current())
		}),
	}
	ps.byName[name] = p
	go func() {
		if err := p.srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("allowlist socket server problem", "container", name, "error", err)
		}
	}()
	slog.Info("allowlist socket created", "container", name, "path", path)
	allowList.Print(path, ps.logJSON)
	return nil
}

// checkBaseDir refuses an allowlist socket directory that other users could tamper with,
// because they could plant symlinks or replace sockets inside it. The directory must belong
// to the user running socket-proxy and must not be writable by group or others, and the same
// must hold for every parent directory (a sticky directory like /tmp is fine, and root may own a parent).
func (ps *allowListSockets) checkBaseDir() error {
	if err := os.MkdirAll(ps.dir, 0o755); err != nil { // #nosec G301 -- traversable by container mounts; writes are refused below
		return err
	}
	resolved, err := filepath.EvalSymlinks(ps.dir)
	if err != nil {
		return err
	}
	euid := uint32(os.Geteuid()) // #nosec G115 -- a uid is never negative
	for dir, first := resolved, true; ; dir, first = filepath.Dir(dir), false {
		fi, err := os.Stat(dir)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("cannot determine the owner of " + dir)
		}
		if first && st.Uid != euid {
			return fmt.Errorf("%s is owned by uid %d, not by the user running socket-proxy (uid %d)", dir, st.Uid, euid)
		}
		if st.Uid != euid && st.Uid != 0 {
			return fmt.Errorf("parent directory %s is owned by uid %d, who could replace %s", dir, st.Uid, ps.dir)
		}
		if fi.Mode().Perm()&0o022 != 0 && fi.Mode()&os.ModeSticky == 0 {
			return fmt.Errorf("%s is writable by group or others (mode %o); restrict it to the user running socket-proxy", dir, fi.Mode().Perm())
		}
		if dir == filepath.Dir(dir) {
			return nil
		}
	}
}

func (ps *allowListSockets) removeByID(id string) {
	ps.mutex.Lock()
	var name string
	for n, p := range ps.byName {
		if p.id == id {
			name = n
			break
		}
	}
	ps.mutex.Unlock()
	if name != "" {
		ps.remove(name)
	}
}

func (ps *allowListSockets) remove(name string) {
	ps.mutex.Lock()
	p, ok := ps.byName[name]
	delete(ps.byName, name)
	ps.mutex.Unlock()
	if !ok {
		return
	}
	p.close()
	slog.Info("allowlist socket removed", "container", name)
}

func (p *allowListSocket) close() {
	_ = p.srv.Close()
	// remove the file only if it is still the one we created
	if fi, err := os.Lstat(p.path); err == nil && os.SameFile(fi, p.info) {
		_ = os.Remove(p.path)
	}
}

// shutdown closes all sockets.
func (ps *allowListSockets) shutdown() {
	ps.mutex.Lock()
	ps.stopped = true
	all := ps.byName
	ps.byName = make(map[string]*allowListSocket)
	ps.mutex.Unlock()
	for _, p := range all {
		p.close()
	}
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
