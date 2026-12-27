package main

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/wollomatic/socket-proxy/internal/config"
)

func TestMountGuardCheck(t *testing.T) {
	g := newMountGuard(
		[]string{"/var/lib/socket-proxy", "/data/real/socket-proxy"}, // as configured, and resolved
		[]string{"/var/lib/socket-proxy-default/docker.sock"},
	)
	for _, tt := range []struct {
		source  string
		refused bool
	}{
		{"/var/lib/socket-proxy", true},         // the directory
		{"/var/lib/socket-proxy/", true},        // with a trailing slash
		{"/var/lib/socket-proxy/traefik", true}, // one container's directory
		{"/var/lib/socket-proxy/traefik/docker.sock", true},
		{"/var/lib/other/../socket-proxy/traefik", true}, // .. is resolved
		{"/var/lib", true},                               // a parent
		{"/", true},                                      // the root
		{"/data/real/socket-proxy/x", true},              // the resolved path
		{"/data", true},                                  // a parent of the resolved path
		{"/var/lib/socket-proxy-default", true},          // contains the default socket
		{"/var/lib/socket-proxy-default/docker.sock", true},
		{"/var/lib/socket-proxy-default/other", false}, // a sibling of the default socket is fine
		{"/var/lib/socket-proxy2", false},              // not a prefix match on the name
		{"/var/lib/socket", false},
		{"/home/user/data", false},
		{"/var/log", false},
		{"myvolume", false}, // a volume name, not a host path
		{"", false},
	} {
		err := g.check(tt.source)
		if (err != nil) != tt.refused {
			t.Errorf("check(%q) = %v, refused should be %v", tt.source, err, tt.refused)
		}
	}
}

// The guard works whatever the allowlist and the configured bind mount restrictions say, on
// every request that can mount something.
func TestSocketDirectoryCannotBeMounted(t *testing.T) {
	useBackend(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	prev := socketMountGuard
	t.Cleanup(func() { socketMountGuard = prev })
	socketMountGuard = newMountGuard([]string{"/var/lib/socket-proxy"}, nil)

	allowAll := config.AllowList{AllowedRequests: map[string][]*regexp.Regexp{http.MethodPost: {regexp.MustCompile(".*")}}} // no bind mount restriction
	do := func(path, body string) int {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		rec := httptest.NewRecorder()
		serveWithAllowList(rec, req, allowAll)
		return rec.Code
	}
	for _, tt := range []struct {
		name, path, body string
		want             int
	}{
		{"binds: the directory", "/v1.50/containers/create", `{"HostConfig":{"Binds":["/var/lib/socket-proxy/traefik:/x:ro"]}}`, 403},
		{"binds: a parent", "/containers/create", `{"HostConfig":{"Binds":["/var/lib:/x"]}}`, 403},
		{"binds: the host root", "/v1.50/containers/create", `{"HostConfig":{"Binds":["/:/host"]}}`, 403},
		{"mounts: bind", "/v1.50/containers/create", `{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/var/lib/socket-proxy","Target":"/x"}]}}`, 403},
		{"mounts: volume with a bind device", "/v1.50/containers/create", `{"HostConfig":{"Mounts":[{"Type":"volume","Target":"/x","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"o":"bind","device":"/var/lib/socket-proxy/a"}}}}]}}`, 403},
		{"volume create with a bind device", "/v1.50/volumes/create", `{"Driver":"local","DriverOpts":{"o":"rbind","device":"/var/lib"}}`, 403},
		{"service create", "/v1.50/services/create", `{"TaskTemplate":{"ContainerSpec":{"Mounts":[{"Type":"bind","Source":"/var/lib/socket-proxy/x","Target":"/x"}]}}}`, 403},
		{"container update", "/v1.50/containers/abc/update", `{"HostConfig":{"Binds":["/var/lib/socket-proxy:/x"]}}`, 403},
		{"volumes-from brings the other container's mount along", "/v1.50/containers/create", `{"HostConfig":{"VolumesFrom":["traefik"]}}`, 403},
		{"an unrelated bind mount", "/v1.50/containers/create", `{"HostConfig":{"Binds":["/home/user/data:/x"]}}`, 200},
		{"a named volume", "/v1.50/containers/create", `{"HostConfig":{"Binds":["data:/x"]}}`, 200},
		{"a request without a body that mounts nothing", "/v1.50/containers/abc/start", ``, 200},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := do(tt.path, tt.body); got != tt.want {
				t.Errorf("status = %d, want %d", got, tt.want)
			}
		})
	}

	socketMountGuard = nil // the feature is off: nothing changes for everybody else
	if got := do("/v1.50/containers/create", `{"HostConfig":{"Binds":["/var/lib/socket-proxy:/x"]}}`); got != 200 {
		t.Errorf("without -allowlistsocketdir nothing may be refused, status = %d", got)
	}
}
