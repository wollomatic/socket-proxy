package config

import (
	"flag"
	"math"
	"os"
	"strconv"
	"testing"

	"github.com/wollomatic/socket-proxy/internal/docker/api/types/container"
)

func resetFlagsForTest(t *testing.T, args []string) func() {
	t.Helper()

	prevCommandLine := flag.CommandLine
	prevArgs := os.Args
	prevDockerLabelPrefix := allowedDockerLabelPrefix

	flag.CommandLine = flag.NewFlagSet(args[0], flag.ContinueOnError)
	flag.CommandLine.SetOutput(os.Stderr)
	os.Args = args

	return func() {
		flag.CommandLine = prevCommandLine
		os.Args = prevArgs
		allowedDockerLabelPrefix = prevDockerLabelPrefix
	}
}

func TestInitConfig_AllowMethodFlagOverridesEnv(t *testing.T) {
	t.Setenv("SP_ALLOW_GET", "/from-env")
	restore := resetFlagsForTest(t, []string{"socket-proxy", "-allowGET=/from-flag"})
	defer restore()

	cfg, err := InitConfig()
	if err != nil {
		t.Fatalf("InitConfig() error = %v", err)
	}

	regexes := cfg.AllowLists.Default.AllowedRequests["GET"]
	if len(regexes) != 1 {
		t.Fatalf("expected 1 GET regex, got %d", len(regexes))
	}
	if !regexes[0].MatchString("/from-flag") {
		t.Fatalf("expected GET regex to match /from-flag, got %q", regexes[0].String())
	}
	if regexes[0].MatchString("/from-env") {
		t.Fatalf("expected env GET regex to be ignored when flag is present, got %q", regexes[0].String())
	}
}

func TestInitConfig_DockerLabelPrefixFlagOverridesEnv(t *testing.T) {
	t.Setenv("SP_DOCKERLABELPREFIX", "from-env")
	restore := resetFlagsForTest(t, []string{"socket-proxy", "-dockerlabelprefix=gameserver-socket-proxy"})
	defer restore()

	_, err := InitConfig()
	if err != nil {
		t.Fatalf("InitConfig() error = %v", err)
	}

	if got, want := allowedDockerLabelPrefix, "gameserver-socket-proxy.allow."; got != want {
		t.Errorf("allowedDockerLabelPrefix = %q, want %q", got, want)
	}
}

func TestInitConfig_InvalidDockerLabelPrefix(t *testing.T) {
	for _, prefix := range []string{
		"Traefik",
		"traefik..proxy",
		"traefik-",
	} {
		t.Run(prefix, func(t *testing.T) {
			restore := resetFlagsForTest(t, []string{"socket-proxy", "-dockerlabelprefix=" + prefix})
			defer restore()

			if _, err := InitConfig(); err == nil {
				t.Fatalf("InitConfig() with dockerlabelprefix %q unexpectedly succeeded", prefix)
			}
		})
	}
}

func TestInitConfig_ShutdownGraceTimeTooLarge(t *testing.T) {
	restore := resetFlagsForTest(t, []string{
		"socket-proxy",
		"-shutdowngracetime=" + strconv.FormatUint(uint64(math.MaxInt)+1, 10),
	})
	defer restore()

	_, err := InitConfig()
	if err == nil {
		t.Fatal("InitConfig() unexpectedly succeeded")
	}
}

func TestInitConfig_WatchdogIntervalTooLarge(t *testing.T) {
	restore := resetFlagsForTest(t, []string{
		"socket-proxy",
		"-watchdoginterval=" + strconv.FormatUint(uint64(math.MaxInt)+1, 10),
	})
	defer restore()

	_, err := InitConfig()
	if err == nil {
		t.Fatal("InitConfig() unexpectedly succeeded")
	}
}

func TestInitConfig_AllowListSocketDir(t *testing.T) {
	tests := []struct {
		name    string
		env     string
		args    []string
		want    string
		wantErr bool
	}{
		{name: "not set means disabled", args: []string{"-proxysocketendpoint=/run/sp.sock"}, want: ""},
		{name: "flag with unix socket mode", args: []string{"-proxysocketendpoint=/run/sp.sock", "-allowlistsocketdir=/run/sp"}, want: "/run/sp"},
		{name: "path is cleaned", args: []string{"-proxysocketendpoint=/run/sp.sock", "-allowlistsocketdir=/run/x/../sp/"}, want: "/run/sp"},
		{name: "env var", env: "/run/from-env", args: []string{"-proxysocketendpoint=/run/sp.sock"}, want: "/run/from-env"},
		{name: "flag overrides env", env: "/run/from-env", args: []string{"-proxysocketendpoint=/run/sp.sock", "-allowlistsocketdir=/run/from-flag"}, want: "/run/from-flag"},
		{name: "default socket inside the directory", args: []string{"-proxysocketendpoint=/run/sp/web/docker.sock", "-allowlistsocketdir=/run/sp"}, wantErr: true},
		{name: "default socket next to the directory", args: []string{"-proxysocketendpoint=/run/sp-default/docker.sock", "-allowlistsocketdir=/run/sp"}, want: "/run/sp"},
		{name: "requires unix socket mode", args: []string{"-allowlistsocketdir=/run/sp"}, wantErr: true},
		{name: "must be absolute", args: []string{"-proxysocketendpoint=/run/sp.sock", "-allowlistsocketdir=run/sp"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// set both explicitly, so that values exported in the environment cannot change the case
			t.Setenv("SP_ALLOWLISTSOCKETDIR", tt.env)
			t.Setenv("SP_PROXYSOCKETENDPOINT", "")
			restore := resetFlagsForTest(t, append([]string{"socket-proxy"}, tt.args...))
			defer restore()

			cfg, err := InitConfig()
			if tt.wantErr {
				if err == nil {
					t.Fatalf("InitConfig() unexpectedly succeeded with AllowListSocketDir %q", cfg.AllowListSocketDir)
				}
				return
			}
			if err != nil {
				t.Fatalf("InitConfig() error = %v", err)
			}
			if cfg.AllowListSocketDir != tt.want {
				t.Errorf("AllowListSocketDir = %q, want %q", cfg.AllowListSocketDir, tt.want)
			}
		})
	}
}

// A socket-proxy instance only builds allowlists from labels with its own -dockerlabelprefix.
// This is what limits per-container sockets to the containers meant for this instance.
func TestContainerAllowList_OnlyUsesOwnLabelPrefix(t *testing.T) {
	restore := resetFlagsForTest(t, []string{"socket-proxy", "-dockerlabelprefix=traefik-socket-proxy"})
	defer restore()
	if _, err := InitConfig(); err != nil {
		t.Fatalf("InitConfig() error = %v", err)
	}

	other := container.Summary{ID: "a", Names: []string{"/other"}, Labels: map[string]string{"socket-proxy.allow.get": "/info"}}
	if _, ok, err := ContainerAllowList(other); err != nil || ok {
		t.Errorf("labels of another prefix must be ignored: ok=%v err=%v", ok, err)
	}
	own := container.Summary{ID: "b", Names: []string{"/own"}, Labels: map[string]string{"traefik-socket-proxy.allow.get": "/info"}}
	if al, ok, err := ContainerAllowList(own); err != nil || !ok || al.ContainerName != "own" {
		t.Errorf("labels of our own prefix must be used: ok=%v err=%v al=%+v", ok, err, al)
	}
}

func TestInitConfig_RelativeEndpointInsideDirIsRefused(t *testing.T) {
	t.Setenv("SP_ALLOWLISTSOCKETDIR", "")
	t.Setenv("SP_PROXYSOCKETENDPOINT", "")
	wd, _ := os.Getwd()
	restore := resetFlagsForTest(t, []string{"socket-proxy", "-proxysocketendpoint=sockets/default.sock", "-allowlistsocketdir=" + wd + "/sockets"})
	defer restore()
	if _, err := InitConfig(); err == nil {
		t.Error("a relative endpoint inside the directory must be refused")
	}
}

func TestInitConfig_RequestLimits(t *testing.T) {
	tests := []struct {
		name        string
		envBody     string
		envTimeout  string
		args        []string
		wantBody    uint
		wantTimeout uint
		wantErr     bool
	}{
		{name: "defaults", wantBody: 4 << 20, wantTimeout: 30},
		{name: "env", envBody: "1048576", envTimeout: "5", wantBody: 1 << 20, wantTimeout: 5},
		{name: "flag overrides env", envBody: "1048576", args: []string{"-maxinspectedbodysize=2048", "-dockerrequesttimeout=7"}, wantBody: 2048, wantTimeout: 7},
		{name: "zero body size", args: []string{"-maxinspectedbodysize=0"}, wantErr: true},
		{name: "zero timeout", args: []string{"-dockerrequesttimeout=0"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("SP_MAXINSPECTEDBODYSIZE", tt.envBody)
			t.Setenv("SP_DOCKERREQUESTTIMEOUT", tt.envTimeout)
			restore := resetFlagsForTest(t, append([]string{"socket-proxy"}, tt.args...))
			defer restore()
			cfg, err := InitConfig()
			if tt.wantErr {
				if err == nil {
					t.Fatal("InitConfig() unexpectedly succeeded")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.MaxInspectedBodySize != tt.wantBody || cfg.DockerRequestTimeout != tt.wantTimeout {
				t.Errorf("got body %d, timeout %d; want %d, %d", cfg.MaxInspectedBodySize, cfg.DockerRequestTimeout, tt.wantBody, tt.wantTimeout)
			}
		})
	}
}
