package gatewayui

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type unitFixture struct {
	t                                                    *testing.T
	dir, bin, config, workingDir, role, unit, executable string
}

func newUnitFixture(t *testing.T, role string) *unitFixture {
	t.Helper()
	dir := t.TempDir()
	f := &unitFixture{t: t, dir: dir, bin: filepath.Join(dir, "bin"), config: filepath.Join(dir, "role files"), workingDir: filepath.Join(dir, "service data"), role: role, unit: "hyperion-gateway@" + role + ".service", executable: filepath.Join(dir, "systemctl")}
	for _, path := range []string{f.bin, f.config, f.workingDir} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("GATEWAY_TEST_DIR", dir)
	f.write("systemctl", `#!/bin/sh
printf '%s\n' "$*" >> "$GATEWAY_TEST_DIR/systemctl.calls"
case " $* " in
  *" show "*) cat "$GATEWAY_TEST_DIR/show" ;;
  *" restart "*) test ! -f "$GATEWAY_TEST_DIR/refuse-restart" ;;
  *) exit 2 ;;
esac
`, 0700)
	f.write("busctl", `#!/bin/sh
printf '%s\n' "$*" >> "$GATEWAY_TEST_DIR/busctl.calls"
cat "$GATEWAY_TEST_DIR/command"
`, 0700)
	f.write(filepath.Join("bin", role), `#!/bin/sh
printf '%s\n' "$PWD" "$@" > "$GATEWAY_TEST_DIR/state.calls"
test ! -f "$GATEWAY_TEST_DIR/refuse-state"
`, 0700)
	f.write("show", f.properties(), 0600)
	f.write(filepath.Join("role files", role+".yaml"), "role: "+role, 0600)
	f.setCommand(f.binaryPath(), []string{f.binaryPath(), "--config", f.configPath()})
	return f
}

func (f *unitFixture) binaryPath() string { return filepath.Join(f.bin, f.role) }
func (f *unitFixture) configPath() string { return filepath.Join(f.config, f.role+".yaml") }

func (f *unitFixture) properties() string {
	return "Id=" + f.unit + "\nLoadState=loaded\nWorkingDirectory=" + f.workingDir + "\nNeedDaemonReload=no\nRootImage=\nRootDirectory=\nBindPaths=\nBindReadOnlyPaths=\nTemporaryFileSystem=\n"
}

func (f *unitFixture) write(name, value string, mode os.FileMode) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, name), []byte(value), mode); err != nil {
		f.t.Fatal(err)
	}
}

func (f *unitFixture) read(name string) string {
	f.t.Helper()
	raw, err := os.ReadFile(filepath.Join(f.dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		f.t.Fatal(err)
	}
	return string(raw)
}

func (f *unitFixture) setCommand(path string, argv []string) {
	f.t.Helper()
	raw, err := json.Marshal(map[string]any{"type": "a(sasbttttuii)", "data": [][]any{{path, argv, false, 0, 0, 0, 0, 0, 0, 0}}})
	if err != nil {
		f.t.Fatal(err)
	}
	f.write("command", string(raw), 0600)
}

func (f *unitFixture) restart(manager string) error {
	return restartSystemd(context.Background(), f.executable, manager, f.bin, f.config, f.role)
}

func TestSystemdRestartFourRoles(t *testing.T) {
	for _, role := range []string{"sgw-c", "sgw-u", "pgw-c", "pgw-u"} {
		t.Run(role, func(t *testing.T) {
			f := newUnitFixture(t, role)
			manager, flag := "systemd", "--system"
			if strings.HasPrefix(role, "pgw-") {
				manager, flag = "systemd-user", "--user"
				f.setCommand(f.binaryPath(), []string{f.binaryPath(), "-config=" + f.configPath()})
			}
			if err := f.restart(manager); err != nil {
				t.Fatal(err)
			}
			calls := f.read("systemctl.calls")
			if !strings.HasPrefix(calls, flag+" --no-ask-password show --all --property="+unitProperties+" -- "+f.unit+"\n") || !strings.HasSuffix(calls, flag+" --no-ask-password restart -- "+f.unit+"\n") {
				t.Fatalf("unexpected systemctl calls %q", calls)
			}
			object := "/org/freedesktop/systemd1/unit/hyperion_2dgateway_40" + strings.ReplaceAll(role, "-", "_2d") + "_2eservice"
			if calls := f.read("busctl.calls"); !strings.HasPrefix(calls, flag+" ") || !strings.Contains(calls, " "+object+" org.freedesktop.systemd1.Service ExecStart") {
				t.Fatalf("incorrect service command property %q", calls)
			}
			want := ""
			if strings.HasSuffix(role, "-c") {
				want = f.workingDir + "\n--config\n" + f.configPath() + "\n--check-state\n"
			}
			if got := f.read("state.calls"); got != want {
				t.Errorf("state check %q, want %q", got, want)
			}
		})
	}
}

func TestSystemdRestartRefusesIncompatibleUnit(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*unitFixture)
	}{
		{"other binary", func(f *unitFixture) {
			f.setCommand("/opt/older/sgw-c", []string{f.binaryPath(), "--config", f.configPath()})
		}},
		{"other config", func(f *unitFixture) {
			f.setCommand(f.binaryPath(), []string{f.binaryPath(), "--config", "/etc/old.yaml"})
		}},
		{"combined argument", func(f *unitFixture) {
			f.setCommand(f.binaryPath(), []string{f.binaryPath(), "--config " + f.configPath()})
		}},
		{"extra argument", func(f *unitFixture) {
			f.setCommand(f.binaryPath(), []string{f.binaryPath(), "--config", f.configPath(), "--check-config"})
		}},
		{"other unit", func(f *unitFixture) {
			f.write("show", strings.Replace(f.properties(), f.unit, "another.service", 1), 0600)
		}},
		{"unloaded", func(f *unitFixture) {
			f.write("show", strings.Replace(f.properties(), "LoadState=loaded", "LoadState=not-found", 1), 0600)
		}},
		{"awaiting reload", func(f *unitFixture) {
			f.write("show", strings.Replace(f.properties(), "NeedDaemonReload=no", "NeedDaemonReload=yes", 1), 0600)
		}},
		{"root image", func(f *unitFixture) {
			f.write("show", strings.Replace(f.properties(), "RootImage=", "RootImage=/opt/root.raw", 1), 0600)
		}},
		{"bind remap", func(f *unitFixture) {
			f.write("show", strings.Replace(f.properties(), "BindPaths=", "BindPaths=/etc/other:/etc/gateway", 1), 0600)
		}},
		{"unknown working directory", func(f *unitFixture) {
			f.write("show", strings.Replace(f.properties(), f.workingDir, "relative", 1), 0600)
		}},
		{"unavailable working directory", func(f *unitFixture) {
			f.write("show", strings.Replace(f.properties(), f.workingDir, f.workingDir+"/missing", 1), 0600)
		}},
		{"missing property", func(f *unitFixture) {
			f.write("show", strings.Replace(f.properties(), "WorkingDirectory="+f.workingDir+"\n", "", 1), 0600)
		}},
		{"missing command", func(f *unitFixture) { f.write("command", `{"type":"a(sasbttttuii)","data":[]}`, 0600) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newUnitFixture(t, "sgw-c")
			tc.change(f)
			if err := f.restart("systemd"); !errors.Is(err, errConfigInput) {
				t.Fatalf("unexpected inspection result %v", err)
			}
			if strings.Contains(f.read("systemctl.calls"), " restart ") || f.read("state.calls") != "" {
				t.Fatal("incompatible unit received a preflight or restart")
			}
		})
	}
}

func TestSystemdRestartPreflightAndPolicyFailures(t *testing.T) {
	t.Run("state rejected", func(t *testing.T) {
		f := newUnitFixture(t, "pgw-c")
		f.write("refuse-state", "", 0600)
		if err := f.restart("systemd"); !errors.Is(err, errConfigInput) {
			t.Fatalf("state result %v", err)
		}
		if f.read("state.calls") == "" || strings.Contains(f.read("systemctl.calls"), " restart ") {
			t.Fatal("expected preflight only")
		}
	})
	t.Run("restart denied", func(t *testing.T) {
		f := newUnitFixture(t, "sgw-u")
		f.write("refuse-restart", "", 0600)
		if err := f.restart("systemd"); !errors.Is(err, errRestart) {
			t.Fatalf("restart result %v", err)
		}
	})
	t.Run("unknown role", func(t *testing.T) {
		f := newUnitFixture(t, "sgw-c")
		f.role = "other"
		if err := f.restart("systemd"); !errors.Is(err, errConfigRole) || f.read("systemctl.calls") != "" {
			t.Fatalf("unknown role result %v", err)
		}
	})
}

func TestSystemdRestartWorkingDirectory(t *testing.T) {
	t.Run("template system default", func(t *testing.T) {
		f := newUnitFixture(t, "sgw-c")
		f.write("show", strings.Replace(f.properties(), "WorkingDirectory="+f.workingDir, "WorkingDirectory=", 1), 0600)
		if err := f.restart("systemd"); err != nil {
			t.Fatal(err)
		}
		if got := f.read("state.calls"); !strings.HasPrefix(got, "/\n") {
			t.Errorf("expected system working directory, got %q", got)
		}
	})
	t.Run("relative configuration from explicit directory", func(t *testing.T) {
		f := newUnitFixture(t, "sgw-c")
		f.write("show", strings.Replace(f.properties(), "WorkingDirectory="+f.workingDir, "WorkingDirectory="+f.config, 1), 0600)
		f.setCommand(f.binaryPath(), []string{f.binaryPath(), "--config", f.role + ".yaml"})
		if err := f.restart("systemd"); err != nil {
			t.Fatal(err)
		}
		if got := f.read("state.calls"); got != f.config+"\n--config\n"+f.configPath()+"\n--check-state\n" {
			t.Errorf("relative configuration preflight %q", got)
		}
	})
}
