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
	allowListSweepInterval       = time.Hour // how often directories of destroyed containers are cleaned up
	maxUnixSocketPath            = 107       // sun_path is 108 bytes including the trailing NUL on Linux
	tempDirPrefix                = ".s"
	tempDirMaxLen                = len(tempDirPrefix) + 10 // os.MkdirTemp appends a random decimal number (up to 10 digits)
)

// Docker's own rule for container names. It also makes the name safe to use as a directory name.
var containerNameRegexp = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]+$`)

// permanentError marks a problem that retrying cannot fix, such as a container name that cannot
// be a directory name. Everything else (Docker not answering, a directory that is temporarily
// unsafe or cannot be removed) is retried.
type permanentError struct{ error }

func (e permanentError) Unwrap() error { return e.error }

func isPermanent(err error) bool {
	var p permanentError
	return errors.As(err, &p)
}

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
	reserved          string        // the default endpoint (-proxysocketendpoint), which must never be inside dir
	requestTimeout    time.Duration // limit for one Docker request that is not the event stream
	retryInterval     time.Duration // wait before reconnecting to Docker after an error
	sweepInterval     time.Duration // how often to remove directories of containers that no longer exist

	mutex   sync.Mutex
	byName  map[string]*allowListSocket
	stopped bool
	base    string // dir with symlinks resolved; fixed after the first successful check, so it cannot be retargeted later
}

func newAllowListSockets(cfg *config.Config) *allowListSockets {
	return &allowListSockets{
		dir:               cfg.AllowListSocketDir,
		fileMode:          cfg.ProxySocketEndpointFileMode,
		socket:            cfg.SocketPath,
		logJSON:           cfg.LogJSON,
		defaultBindMounts: cfg.AllowLists.Default.AllowedBindMounts,
		reserved:          cfg.ProxySocketEndpoint,
		requestTimeout:    time.Duration(cfg.DockerRequestTimeout) * time.Second,
		retryInterval:     allowListSocketRetryInterval,
		sweepInterval:     allowListSweepInterval,
		byName:            make(map[string]*allowListSocket),
	}
}

// validate checks the socket directory once, so that a misconfiguration stops socket-proxy at
// startup instead of only showing up as a warning for every container later.
func (ps *allowListSockets) validate() error {
	ps.mutex.Lock()
	defer ps.mutex.Unlock()
	_, err := ps.checkBaseDir()
	return err
}

// resolvedDir is the socket directory with its symlinks resolved, once validate has succeeded.
func (ps *allowListSockets) resolvedDir() string {
	ps.mutex.Lock()
	defer ps.mutex.Unlock()
	return ps.base
}

// resolveFilePath resolves the symlinks in the directory of a file that may not be a link itself.
func resolveFilePath(file string) string {
	dir, err := filepath.EvalSymlinks(filepath.Dir(file))
	if err != nil {
		return file
	}
	return filepath.Join(dir, filepath.Base(file))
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
	// Cancelling on every return also ends the event stream when we give up early (for example
	// when listing the containers fails), so retries do not leave streams and goroutines behind.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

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
	for _, action := range []string{"create", "start", "restart", "rename", "destroy"} {
		filter.Add("event", action)
	}
	eventsChan, errChan := dockerClient.Events(ctx, events.ListOptions{Filters: filter})

	if err := ps.reconcile(ctx, dockerClient); err != nil {
		return err
	}
	sweep := time.NewTicker(ps.sweepInterval)
	defer sweep.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-sweep.C:
			if containers, err := ps.listContainers(ctx, dockerClient, container.ListOptions{All: true}); err != nil {
				slog.Warn("allowlist sockets: cannot clean up directories of destroyed containers", "error", err)
			} else {
				ps.sweep(containers)
			}
		case event, ok := <-eventsChan:
			if !ok {
				return errors.New("Docker event stream closed")
			}
			switch event.Action {
			case "destroy":
				ps.removeByID(event.Actor.ID) // the container is gone; its directory is cleaned up later
			default:
				if err := ps.syncContainer(ctx, dockerClient, event.Actor.ID); err != nil {
					slog.Warn("allowlist sockets: cannot update container", "id", shortID(event.Actor.ID), "error", err)
					if !isPermanent(err) {
						// no later event may come for this container, so start over: reconnecting
						// reconciles everything again after the retry interval
						return fmt.Errorf("container %s: %w", shortID(event.Actor.ID), err)
					}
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
	containers, err := ps.listContainers(ctx, dockerClient, container.ListOptions{All: true})
	if err != nil {
		return err
	}
	seen := make(map[string]bool)
	var retry error // problems that may go away, which must not leave a socket missing for good
	alive := make(map[string]bool, len(containers))
	for _, cntr := range containers {
		alive[cntr.ID] = true
	}
	for _, cntr := range containers {
		allowList, ok, err := config.ContainerAllowList(cntr)
		if err != nil {
			slog.Warn("allowlist sockets: ignoring container with invalid labels", "id", shortID(cntr.ID), "error", err)
			continue
		}
		if !ok {
			continue
		}
		if err := ps.ensureChecked(allowList, func(id string) (bool, error) { return alive[id], nil }); err != nil {
			slog.Warn("allowlist sockets: cannot create socket", "container", allowList.ContainerName, "error", err)
			if !isPermanent(err) {
				retry = errors.Join(retry, fmt.Errorf("container %s: %w", allowList.ContainerName, err))
			}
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
		// Only the socket goes. The container may still exist (for example under another name) and
		// still have the directory mounted, so the directory and the record of its owner stay.
		ps.remove(name)
	}
	ps.sweep(containers)
	return retry
}

func (ps *allowListSockets) syncContainer(ctx context.Context, dockerClient *client.Client, id string) error {
	filter := filters.NewArgs()
	filter.Add("id", id)
	containers, err := ps.listContainers(ctx, dockerClient, container.ListOptions{All: true, Filters: filter})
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
		ps.release(id) // fail closed: invalid labels mean no access, but the container still exists
		return permanentError{err}
	}
	if !ok {
		ps.release(id)
		return nil
	}
	return ps.ensureChecked(allowList, func(previous string) (bool, error) {
		return ps.containerExists(ctx, dockerClient, previous)
	})
}

// listContainers lists containers with a deadline, so that a Docker that accepts the request but
// does not answer cannot stall the event loop (the event stream has its own, longer-lived context).
func (ps *allowListSockets) listContainers(ctx context.Context, dockerClient *client.Client, opts container.ListOptions) ([]container.Summary, error) {
	ctx, cancel := context.WithTimeout(ctx, ps.requestTimeout)
	defer cancel()
	return dockerClient.ContainerList(ctx, opts)
}

// containerExists reports whether Docker still has a container with exactly this ID.
func (ps *allowListSockets) containerExists(ctx context.Context, dockerClient *client.Client, id string) (bool, error) {
	filter := filters.NewArgs()
	filter.Add("id", id)
	containers, err := ps.listContainers(ctx, dockerClient, container.ListOptions{All: true, Filters: filter})
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(containers, func(c container.Summary) bool { return c.ID == id }), nil
}

// ensure makes sure a socket for the container exists and serves the given allowlist.
// If the directory was last given to another container, that container is assumed to exist.
func (ps *allowListSockets) ensure(allowList config.AllowList) error {
	return ps.ensureChecked(allowList, nil)
}

// ensureChecked is ensure with a way to find out whether the previous owner of the directory
// (as recorded on disk) still exists. A nil exists means every previous owner still does.
func (ps *allowListSockets) ensureChecked(allowList config.AllowList, exists func(id string) (bool, error)) error {
	name := allowList.ContainerName
	if len(allowList.AllowedBindMounts) == 0 {
		// no bindmountfrom label: keep the global restriction instead of silently allowing every bind mount
		allowList.AllowedBindMounts = ps.defaultBindMounts
	}
	if !containerNameRegexp.MatchString(name) {
		return permanentError{fmt.Errorf("container name %q cannot be used as a directory name", name)}
	}

	ps.mutex.Lock()
	defer ps.mutex.Unlock()
	if ps.stopped {
		return errors.New("shutting down")
	}
	// Validate the socket directory, and resolve it once, before anything is created or removed
	// in it. All paths below are built from the resolved directory, never from the configured one.
	base, err := ps.checkBaseDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(base, name)
	path := filepath.Join(dir, allowListSocketName)
	if existing, ok := ps.byName[name]; ok {
		if existing.id == allowList.ID {
			if fi, err := os.Lstat(existing.path); err == nil && os.SameFile(fi, existing.info) {
				existing.set(allowList)
				return nil
			}
			// somebody removed or replaced the socket file: serve a new one instead of a dead one
			slog.Warn("allowlist socket file vanished or was replaced, creating it again", "container", name)
			existing.close()
			delete(ps.byName, name)
		} else {
			// A different container took over this name. Never hand its allowlist to the old
			// container: close its socket. If the old container is gone, keep the directory: the
			// new container may have mounted it already (Docker does not wait for us), and
			// removing it would leave that container with a deleted directory. If the old
			// container still exists (renamed, say), it may still have the directory mounted, so
			// the directory itself is removed: a bind mount follows the directory, not its path,
			// so the old container is left with a deleted, empty directory and the new one gets
			// a fresh one. The old entry stays until this is done, so a failure is retried before
			// anything is published in the directory.
			living := true
			if exists != nil {
				var err error
				if living, err = exists(existing.id); err != nil {
					return fmt.Errorf("cannot tell whether the previous container of %q still exists: %w", name, err)
				}
			}
			existing.close()
			if living {
				if err := os.RemoveAll(dir); err != nil {
					return fmt.Errorf("cannot replace the directory of the previous container named %q: %w", name, err)
				}
				slog.Warn("allowlist socket replaced, a new container took the name: a container that was already started before this still has the old directory mounted and must be restarted", "container", name)
			} else {
				slog.Info("allowlist socket replaced, a new container took the name of a removed one", "container", name)
			}
			delete(ps.byName, name)
		}
	} else if err := replaceDirectoryOfLivingPreviousOwner(base, name, allowList.ID, exists); err != nil {
		return err
	}

	// the socket is first created at a temporary path, so check that one as well
	tempPath := filepath.Join(base, strings.Repeat("t", tempDirMaxLen), allowListSocketName)
	for _, candidate := range []string{path, tempPath} {
		if n := len(candidate); n > maxUnixSocketPath {
			return permanentError{fmt.Errorf("socket path is too long for a unix socket (%d > %d bytes): %s; use a shorter -allowlistsocketdir", n, maxUnixSocketPath, candidate)}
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
	// remember who this directory belongs to, also across restarts of socket-proxy
	if err := writeOwner(base, name, allowList.ID); err != nil {
		return err
	}

	// The container's directory may be writable by the container itself, and chmod follows
	// symlinks. So create and chmod the socket in a private directory that only we can
	// reach, then move it into place; rename does not follow symlinks and replaces a stale
	// socket atomically.
	tempDir, err := os.MkdirTemp(base, tempDirPrefix)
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
	err = os.Rename(tempSocket, path)
	if errors.Is(err, os.ErrPermission) && replaceEmptyDirectory(dir) {
		// Docker creates a missing mount source itself, as root, when a container is started
		// before socket-proxy has made its directory (after a reboot, say). We own the socket
		// directory, so an empty directory like that can be replaced with one of our own.
		slog.Warn("allowlist socket directory was not writable and empty, replaced it: a container that was already started before this has the old directory mounted and must be restarted", "container", name)
		err = os.Rename(tempSocket, path)
	}
	if err != nil {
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
	// The container may have been renamed: its sockets under other names would serve a directory
	// nobody is told about any more. Closing a socket does not release a mount, so the old
	// directory and its owner record stay.
	for other, q := range ps.byName {
		if q.id == allowList.ID && other != name {
			delete(ps.byName, other)
			q.close()
			slog.Info("allowlist socket removed, the container was renamed", "container", other, "now", name)
		}
	}
	go func() {
		if err := p.srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("allowlist socket server problem", "container", name, "error", err)
		}
	}()
	slog.Info("allowlist socket created", "container", name, "path", path)
	allowList.Print(path, ps.logJSON)
	return nil
}

// replaceEmptyDirectory replaces dir with a new, empty directory that belongs to us. It does
// nothing if dir has anything in it.
func replaceEmptyDirectory(dir string) bool {
	if err := os.Remove(dir); err != nil { // not RemoveAll: only an empty directory goes
		return false
	}
	return os.Mkdir(dir, 0o755) == nil // #nosec G301 -- the directory is only a mount point; access is decided by who mounts it
}

// checkBaseDir refuses an allowlist socket directory that other users could tamper with,
// because they could plant symlinks or replace sockets inside it. The directory must belong
// to the user running socket-proxy and must not be writable by group or others, and the same
// must hold for every parent directory (a sticky directory like /tmp is fine, and root may own a parent).
//
// It returns the directory with all symlinks resolved. The first successful check fixes this
// resolved path, and everything is done through it from then on: a symlink in the configured
// path can no longer be pointed somewhere else after the check, and the directories that are
// checked are the ones that are really used.
func (ps *allowListSockets) checkBaseDir() (string, error) {
	resolved := ps.base
	if resolved == "" {
		resolved = ps.dir
	}
	if err := os.MkdirAll(resolved, 0o755); err != nil { // #nosec G301 -- traversable by container mounts; writes are refused below
		return "", err
	}
	if ps.base == "" {
		var err error
		if resolved, err = filepath.EvalSymlinks(resolved); err != nil {
			return "", err
		}
		if err := ps.checkReserved(resolved); err != nil {
			return "", err
		}
	}
	// Check the resolved path, which is the one that is used, and also the path as configured:
	// if it goes through a symlink, whoever can write to the directory holding that symlink
	// could point it elsewhere. Symlinks through safe directories stay possible.
	if ps.base == "" {
		if err := ps.checkChain(ps.dir); err != nil {
			return "", err
		}
	}
	if err := ps.checkChain(resolved); err != nil {
		return "", err
	}
	ps.base = resolved
	return resolved, nil
}

// checkChain checks dir and every directory above it (see checkBaseDir). dir itself must belong
// to the user running socket-proxy.
func (ps *allowListSockets) checkChain(start string) error {
	euid := uint32(os.Geteuid()) // #nosec G115 -- a uid is never negative
	for dir, first := start, true; ; dir, first = filepath.Dir(dir), false {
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
		// the sticky exception is for parents like /tmp only: in the directory itself, others could
		// create directories (and sockets) that we would then publish into
		if fi.Mode().Perm()&0o022 != 0 && (first || fi.Mode()&os.ModeSticky == 0) {
			return fmt.Errorf("%s is writable by group or others (mode %o); restrict it to the user running socket-proxy", dir, fi.Mode().Perm())
		}
		if dir == filepath.Dir(dir) {
			return nil
		}
	}
}

// checkReserved refuses a directory that contains the default endpoint (-proxysocketendpoint),
// because a per-container socket or the replacement of a directory could then take that
// socket's place. The comparison uses resolved paths, so symlinks cannot hide an overlap.
func (ps *allowListSockets) checkReserved(base string) error {
	if ps.reserved == "" {
		return nil
	}
	reserved, err := filepath.Abs(ps.reserved)
	if err != nil {
		return err
	}
	parent := filepath.Dir(reserved)
	if resolved, err := filepath.EvalSymlinks(parent); err == nil {
		parent = resolved
	}
	endpoint := filepath.Join(parent, filepath.Base(reserved))
	if rel, err := filepath.Rel(base, endpoint); err != nil || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
		return fmt.Errorf("the default socket %s is inside the allowlist socket directory %s: use separate directories", ps.reserved, ps.dir)
	}
	return nil
}

// ownerFilePrefix names the files in the socket directory that record which container a
// directory belongs to. Container names start with a letter or digit, so these never clash with
// a container directory. Consumers only mount their own directory, so they cannot reach them.
const ownerFilePrefix = ".owner."

func ownerFile(base, name string) string {
	return filepath.Join(base, ownerFilePrefix+name)
}

// readOwner returns the ID of the container that directory <base>/<name> was last given to.
// It is "" if there is no record. Any other problem is an error, never "no record": a record that
// cannot be read must not allow the directory to be reused.
func readOwner(base, name string) (string, error) {
	b, err := os.ReadFile(ownerFile(base, name)) // #nosec G304 -- name has been checked with containerNameRegexp
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// writeOwner records the container that directory <base>/<name> is given to. It replaces the
// file in one step, so a crash never leaves a half-written record.
func writeOwner(base, name, id string) error {
	tmp, err := os.CreateTemp(base, ".o")
	if err != nil {
		return err
	}
	_, writeErr := tmp.WriteString(id)
	if err := errors.Join(writeErr, tmp.Close()); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), ownerFile(base, name)); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return nil
}

// replaceDirectoryOfLivingPreviousOwner covers a name that changed hands while socket-proxy was
// not running (or that it has not seen yet), which the in-memory registry cannot know about: if
// the directory was last given to a different container that still exists (for example one that
// was renamed), that container may still have the directory mounted, so the directory is replaced,
// just like a takeover while running. If the previous owner is gone, the directory is kept, so
// consumers keep working across a restart of socket-proxy. Whenever this cannot be settled (an
// unreadable record, Docker not answering, a directory that cannot be removed) it returns an error,
// so that nothing is published in a directory somebody else may hold. The record stays until the
// directory has been replaced, so the next attempt checks again.
func replaceDirectoryOfLivingPreviousOwner(base, name, id string, exists func(id string) (bool, error)) error {
	previous, err := readOwner(base, name)
	if err != nil {
		return fmt.Errorf("cannot read who owns the directory of %q: %w", name, err)
	}
	if previous == "" || previous == id {
		return nil
	}
	if exists != nil {
		living, err := exists(previous)
		if err != nil {
			return fmt.Errorf("cannot tell whether the previous container of %q still exists: %w", name, err)
		}
		if !living {
			return nil
		}
	}
	if err := os.RemoveAll(filepath.Join(base, name)); err != nil {
		return fmt.Errorf("cannot replace the directory of the previous container named %q: %w", name, err)
	}
	slog.Warn("allowlist socket directory replaced, a new container took the name while socket-proxy was not running: a container that was already started before this still has the old directory mounted and must be restarted", "container", name, "previous", shortID(previous))
	return nil
}

// removeByID removes the sockets of a container that is gone. Its directory and the record of its
// owner stay for now: a replacement may be using the directory already, so sweep removes them later,
// when the list of containers is known.
func (ps *allowListSockets) removeByID(id string) { ps.release(id) }

// release removes every socket of the container. Closing a socket does not release a container's
// mount, so neither the directory nor the record of its owner is touched.
func (ps *allowListSockets) release(id string) {
	ps.mutex.Lock()
	var names []string
	for n, p := range ps.byName {
		if p.id == id {
			names = append(names, n)
		}
	}
	ps.mutex.Unlock()
	for _, name := range names {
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

// sweep removes the directories that socket-proxy handed out to containers that no longer exist,
// together with the record of their owner. Directories without such a record are never touched:
// the administrator may have created them for a container that does not exist yet. A directory is
// also kept while any container uses its name, because that container may be about to mount it.
// Only empty directories go (apart from our own socket file), so nothing of anybody's is deleted.
func (ps *allowListSockets) sweep(containers []container.Summary) {
	alive := make(map[string]bool, len(containers))
	inUse := make(map[string]bool)
	for _, cntr := range containers {
		alive[cntr.ID] = true
		for _, n := range cntr.Names {
			inUse[strings.TrimPrefix(n, "/")] = true
		}
	}
	ps.mutex.Lock()
	defer ps.mutex.Unlock()
	if ps.stopped || ps.base == "" {
		return
	}
	entries, err := os.ReadDir(ps.base)
	if err != nil {
		return
	}
	for _, entry := range entries {
		name, isRecord := strings.CutPrefix(entry.Name(), ownerFilePrefix)
		if !isRecord || !containerNameRegexp.MatchString(name) {
			continue
		}
		owner, err := readOwner(ps.base, name)
		if err != nil || owner == "" || alive[owner] || inUse[name] {
			continue
		}
		if _, served := ps.byName[name]; served {
			continue
		}
		dir := filepath.Join(ps.base, name)
		if fi, err := os.Lstat(filepath.Join(dir, allowListSocketName)); err == nil && fi.Mode()&os.ModeSocket != 0 {
			_ = os.Remove(filepath.Join(dir, allowListSocketName)) // a stale socket of ours
		}
		if err := os.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.Debug("allowlist sockets: directory of a destroyed container is not empty, keeping it", "container", name)
			continue
		}
		_ = os.Remove(ownerFile(ps.base, name))
		slog.Info("allowlist socket directory of a destroyed container removed", "container", name)
	}
}

// close stops the server right away, for example because the container is gone.
func (p *allowListSocket) close() {
	_ = p.srv.Close()
	p.removeFile()
}

// shutdown stops accepting connections and lets running requests finish until ctx ends,
// then closes whatever is left.
func (p *allowListSocket) shutdown(ctx context.Context) {
	if err := p.srv.Shutdown(ctx); err != nil {
		_ = p.srv.Close()
	}
	p.removeFile()
}

// removeFile removes the socket file only if it is still the one we created.
func (p *allowListSocket) removeFile() {
	if fi, err := os.Lstat(p.path); err == nil && os.SameFile(fi, p.info) {
		_ = os.Remove(p.path)
	}
}

// shutdown closes all sockets right away.
func (ps *allowListSockets) shutdown() {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // no grace time
	ps.shutdownGracefully(ctx)
}

// shutdownGracefully closes all sockets. Running requests may finish until ctx ends, like on the
// main server. The directories and the records of their owners stay, so that consumers keep
// working after socket-proxy has restarted.
func (ps *allowListSockets) shutdownGracefully(ctx context.Context) {
	ps.mutex.Lock()
	ps.stopped = true
	all := ps.byName
	ps.byName = make(map[string]*allowListSocket)
	ps.mutex.Unlock()
	var wg sync.WaitGroup
	for _, p := range all {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.shutdown(ctx)
		}()
	}
	wg.Wait()
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
