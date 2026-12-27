package main

import (
	"fmt"
	"path/filepath"
	"strings"
)

// mountGuard rejects bind mounts that would give a client the sockets of per-container allowlists.
//
// A client that may create containers (with or without a bind mount restriction of its own) could
// otherwise mount the directory of another container, or a directory that contains it, and then use
// that container's allowlist. The check compares path text, like the other bind mount checks, so it
// cannot see through symlinks on the host; the configured and the resolved path are both guarded.
type mountGuard struct {
	dirs  []string // the socket directory: it and everything above or below it
	files []string // the default socket: it and everything above it
}

// socketMountGuard is nil unless -allowlistsocketdir is set.
var socketMountGuard *mountGuard

// newMountGuard guards the per-container socket directory (as configured, and with its symlinks
// resolved) and the default socket file, so that the default allowlist cannot be reached by
// mounting it either.
func newMountGuard(dirs []string, files []string) *mountGuard {
	g := &mountGuard{}
	seen := map[string]bool{}
	for _, d := range dirs {
		if d = filepath.Clean(d); d != "." && !seen[d] {
			seen[d] = true
			g.dirs = append(g.dirs, d)
		}
	}
	for _, f := range files {
		if f = filepath.Clean(f); f != "." && !seen[f] {
			seen[f] = true
			g.files = append(g.files, f)
		}
	}
	return g
}

// within reports whether path is dir or lies below it.
func within(dir, path string) bool {
	return dir == "/" || path == dir || strings.HasPrefix(path, dir+"/")
}

// check is a sourceCheck: it refuses a bind source that is, contains or lies in a guarded directory,
// or that is or contains the default socket. Sources that are not absolute paths are volume names.
func (g *mountGuard) check(source string) error {
	if !strings.HasPrefix(source, "/") {
		return nil
	}
	source = filepath.Clean(source)
	for _, d := range g.dirs {
		if within(d, source) || within(source, d) {
			return fmt.Errorf("bind mount source %s overlaps the allowlist socket directory %s", source, d)
		}
	}
	for _, f := range g.files {
		if within(source, f) {
			return fmt.Errorf("bind mount source %s contains the default socket %s", source, f)
		}
	}
	return nil
}
