package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"gopkg.in/yaml.v3"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gatewayui"
)

var demoRoles = [...]string{"pgw-u", "sgw-u", "pgw-c", "sgw-c"}

// The browser socket was opened by the launcher before unshare. Require a
// fresh, loopback-only network owned by our single-ID user namespace before
// bringing up links or creating gateway processes that can configure a TUN.
func checkDemoNamespace() error {
	mapping, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		return err
	}
	fields := strings.Fields(string(mapping))
	if len(fields) != 3 || fields[0] != "0" || fields[2] != "1" {
		return errors.New("demo requires a dedicated user namespace; use scripts/console-demo.py")
	}
	netns, err := os.Open("/proc/self/ns/net")
	if err != nil {
		return err
	}
	defer netns.Close()
	fd, err := unix.IoctlRetInt(int(netns.Fd()), unix.NS_GET_USERNS)
	if err != nil {
		return fmt.Errorf("verify network namespace owner: %w", err)
	}
	owner := os.NewFile(uintptr(fd), "network namespace owner")
	defer owner.Close()
	info, err := owner.Stat()
	if err != nil {
		return err
	}
	current, err := os.Stat("/proc/self/ns/user")
	if err != nil {
		return err
	}
	links, err := net.Interfaces()
	if err != nil {
		return err
	}
	if !os.SameFile(info, current) || len(links) != 1 || links[0].Name != "lo" || links[0].Flags&net.FlagUp != 0 {
		return errors.New("demo requires a newly created private network; use scripts/console-demo.py")
	}
	return nil
}

type demoChild struct {
	cmd  *exec.Cmd
	done chan struct{}
	err  error // read only after done closes
}

type demoFleet struct {
	mu        sync.Mutex
	configDir string
	binDir    string
	stateDir  string
	children  map[string]*demoChild
	closed    bool
}

// startDemo starts serving the local sample. Persistent role state and logs
// live beside the console password in this invocation's private directory.
func startDemo(configDir, binDir, stateDir string) (restart func(context.Context, string) error, closeDemo func(), err error) {
	if err := checkDemoNamespace(); err != nil {
		return nil, nil, err
	}
	if !filepath.IsAbs(binDir) || !filepath.IsAbs(configDir) || !filepath.IsAbs(stateDir) {
		return nil, nil, errors.New("demo paths must be absolute")
	}
	if b, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		return nil, nil, fmt.Errorf("bring up private loopback: %w: %s", err, b)
	}
	for _, suffix := range []int{2, 3, 30, 31, 32, 33, 40, 41} {
		address := fmt.Sprintf("10.77.0.%d/32", suffix)
		if b, err := exec.Command("ip", "addr", "add", address, "dev", "lo").CombinedOutput(); err != nil {
			return nil, nil, fmt.Errorf("add private lab address: %w: %s", err, b)
		}
	}
	f := &demoFleet{configDir: configDir, binDir: binDir, stateDir: stateDir, children: make(map[string]*demoChild)}
	for _, role := range demoRoles {
		if err := f.start(role); err != nil {
			f.close()
			return nil, nil, err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, role := range demoRoles {
		if err := f.waitReady(ctx, role); err != nil {
			f.close()
			return nil, nil, err
		}
	}
	return f.restart, f.close, nil
}

func (f *demoFleet) start(role string) error {
	workdir := filepath.Join(f.stateDir, role)
	if err := os.MkdirAll(workdir, 0700); err != nil {
		return err
	}
	logFile, err := os.OpenFile(filepath.Join(workdir, "gateway.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	defer logFile.Close()
	cmd := exec.Command(filepath.Join(f.binDir, role), "--config", filepath.Join(f.configDir, role+".yaml"))
	cmd.Dir, cmd.Stdout, cmd.Stderr = workdir, logFile, logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start demo %s: %w", role, err)
	}
	child := &demoChild{cmd: cmd, done: make(chan struct{})}
	f.children[role] = child
	go func() {
		child.err = cmd.Wait()
		close(child.done)
	}()
	return nil
}

func (f *demoFleet) waitReady(ctx context.Context, role string) error {
	var settings struct {
		Listen string `yaml:"management_listen"`
	}
	b, err := os.ReadFile(filepath.Join(f.configDir, role+".yaml"))
	if err != nil {
		return err
	}
	if err := yaml.Unmarshal(b, &settings); err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(settings.Listen)
	if err != nil {
		return fmt.Errorf("demo %s management address: %w", role, err)
	}
	if host == "" || host == "0.0.0.0" {
		host = "127.0.0.1"
	} else if host == "::" {
		host = "::1"
	}
	address := net.JoinHostPort(host, port)
	child := f.children[role]
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-child.done:
			return fmt.Errorf("demo %s exited (%v); inspect its gateway.log", role, child.err)
		case <-ctx.Done():
			return fmt.Errorf("waiting for demo %s management listener: %w", role, ctx.Err())
		case <-ticker.C:
			if gatewayui.RoleResponding(ctx, role, address) {
				if err := child.cmd.Process.Signal(syscall.Signal(0)); err != nil {
					return fmt.Errorf("demo %s is no longer running: %w", role, err)
				}
				select {
				case <-child.done:
					return fmt.Errorf("demo %s exited (%v); inspect its gateway.log", role, child.err)
				default:
					return nil
				}
			}
		}
	}
}

func (f *demoFleet) stop(role string) {
	child := f.children[role]
	if child == nil {
		return
	}
	_ = child.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-child.done:
	case <-time.After(5 * time.Second):
		_ = child.cmd.Process.Kill()
		<-child.done
	}
	delete(f.children, role)
}

func (f *demoFleet) restart(ctx context.Context, role string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return errors.New("demo is shutting down")
	}
	known := false
	for _, name := range demoRoles {
		if name == role {
			known = true
			break
		}
	}
	if !known {
		return errors.New("unknown demo role")
	}
	flags := []string{"--check-config"}
	if role == "sgw-c" || role == "pgw-c" {
		flags = append(flags, "--check-state")
	}
	for _, flag := range flags {
		check := exec.CommandContext(ctx, filepath.Join(f.binDir, role), "--config", filepath.Join(f.configDir, role+".yaml"), flag)
		check.Dir = filepath.Join(f.stateDir, role)
		if err := check.Run(); err != nil {
			return fmt.Errorf("demo %s preflight %s failed", role, flag)
		}
	}
	f.stop(role)
	if err := f.start(role); err != nil {
		return err
	}
	ready, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	return f.waitReady(ready, role)
}

func (f *demoFleet) close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	for i := len(demoRoles) - 1; i >= 0; i-- {
		f.stop(demoRoles[i])
	}
}
