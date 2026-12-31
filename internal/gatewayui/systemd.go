package gatewayui

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
)

const unitProperties = "Id,LoadState,NeedDaemonReload,WorkingDirectory,RootDirectory,RootImage,BindPaths,BindReadOnlyPaths,TemporaryFileSystem"

// restartSystemd checks the loaded unit before granting a restart for the staged configuration.
func restartSystemd(ctx context.Context, executable, manager, binDir, configDir, role string) error {
	if _, ok := roleFields[role]; !ok {
		return errConfigRole
	}
	managerArg := "--system"
	switch manager {
	case "systemd-user":
		managerArg = "--user"
	case "systemd":
	default:
		return fmt.Errorf("%w: unknown service manager", errRestart)
	}
	unit := "hyperion-gateway@" + role + ".service"
	raw, err := exec.CommandContext(ctx, executable, managerArg, "--no-ask-password", "show", "--all", "--property="+unitProperties, "--", unit).Output()
	if err != nil {
		return fmt.Errorf("%w: systemctl could not inspect the gateway unit", errRestart)
	}
	workingDir, err := unitWorkingDirectory(raw, unit, manager)
	if err != nil {
		return err
	}

	// systemctl show renders argv[] as a single string. Read the same manager's
	// D-Bus property to preserve individual arguments, including spaces in paths.
	object := "/org/freedesktop/systemd1/unit/hyperion_2dgateway_40" + strings.ReplaceAll(role, "-", "_2d") + "_2eservice"
	busctl := filepath.Join(filepath.Dir(executable), "busctl")
	raw, err = exec.CommandContext(ctx, busctl, managerArg, "--json=short", "get-property", "org.freedesktop.systemd1", object, "org.freedesktop.systemd1.Service", "ExecStart").Output()
	if err != nil {
		return fmt.Errorf("%w: busctl could not inspect the gateway command", errRestart)
	}
	binary := filepath.Join(binDir, role)
	config := filepath.Join(configDir, role+".yaml")
	if !matchingCommand(raw, workingDir, binary, config) {
		return fmt.Errorf("%w: the loaded unit must start this role's installed binary directly with the selected configuration", errConfigInput)
	}

	if role == "sgw-c" || role == "pgw-c" {
		cmd := exec.CommandContext(ctx, binary, "--config", config, "--check-state")
		cmd.Dir = workingDir
		if out, err := cmd.CombinedOutput(); err != nil {
			if strings.Contains(string(out), controlstate.ErrIdentityMismatch.Error()) {
				return fmt.Errorf("%w: the saved sessions belong to the previous settings. On a gateway from deploy/install.sh, apply the new ones with: sudo hyperion-gateway apply", errConfigInput)
			}
			return fmt.Errorf("%w: controller state preflight failed. Check journal access, identity and required credentials", errConfigInput)
		}
	}
	if err := exec.CommandContext(ctx, executable, managerArg, "--no-ask-password", "restart", "--", unit).Run(); err != nil {
		return fmt.Errorf("%w: systemctl could not confirm the gateway restart", errRestart)
	}
	return nil
}

func unitWorkingDirectory(raw []byte, unit, manager string) (string, error) {
	properties := make(map[string]string)
	for line := range strings.SplitSeq(strings.TrimSuffix(string(raw), "\n"), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if _, duplicate := properties[key]; !ok || duplicate {
			return "", fmt.Errorf("%w: could not read the loaded unit properties", errConfigInput)
		}
		properties[key] = value
	}
	for key := range strings.SplitSeq(unitProperties, ",") {
		if _, present := properties[key]; !present {
			return "", fmt.Errorf("%w: the service manager omitted a required unit property", errConfigInput)
		}
	}
	if properties["Id"] != unit || properties["LoadState"] != "loaded" || properties["NeedDaemonReload"] != "no" {
		return "", fmt.Errorf("%w: verify the selected gateway unit is installed and systemd has reloaded it", errConfigInput)
	}
	if root := properties["RootDirectory"]; root != "" && root != "/" {
		return "", fmt.Errorf("%w: the unit uses a different filesystem root", errConfigInput)
	}
	for _, key := range []string{"RootImage", "BindPaths", "BindReadOnlyPaths", "TemporaryFileSystem"} {
		if properties[key] != "" {
			return "", fmt.Errorf("%w: cannot verify paths in a unit with a remapped filesystem", errConfigInput)
		}
	}
	dir := properties["WorkingDirectory"]
	if dir == "" && manager == "systemd-user" {
		account, err := user.Current()
		if err != nil {
			return "", fmt.Errorf("%w: cannot resolve the user manager's working directory", errConfigInput)
		}
		dir = account.HomeDir
	} else if dir == "" {
		dir = "/"
	}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return "", fmt.Errorf("%w: configure an absolute unit working directory", errConfigInput)
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("%w: the unit working directory is inaccessible", errConfigInput)
	}
	return dir, nil
}

func matchingCommand(raw []byte, workingDir, binary, config string) bool {
	var prop struct {
		Type string              `json:"type"`
		Data [][]json.RawMessage `json:"data"`
	}
	if json.Unmarshal(raw, &prop) != nil || prop.Type != "a(sasbttttuii)" || len(prop.Data) != 1 || len(prop.Data[0]) < 3 {
		return false
	}
	var path string
	var argv []string
	var ignoreFailure bool
	fields := prop.Data[0]
	if json.Unmarshal(fields[0], &path) != nil || json.Unmarshal(fields[1], &argv) != nil || json.Unmarshal(fields[2], &ignoreFailure) != nil {
		return false
	}
	if !filepath.IsAbs(binary) || !filepath.IsAbs(config) || path != binary || len(argv) < 2 || argv[0] != binary || ignoreFailure {
		return false
	}
	var configArg string
	switch {
	case len(argv) == 3 && (argv[1] == "--config" || argv[1] == "-config"):
		configArg = argv[2]
	case len(argv) == 2:
		flag, value, ok := strings.Cut(argv[1], "=")
		if !ok || (flag != "--config" && flag != "-config") {
			return false
		}
		configArg = value
	default:
		return false
	}
	if configArg == "" || strings.ContainsAny(configArg, "$\x00") {
		return false
	}
	if !filepath.IsAbs(configArg) {
		// Joining paths containing a parent traversal could collapse a symlink
		// differently from the kernel's lookup when the gateway opens its file.
		for part := range strings.SplitSeq(configArg, string(filepath.Separator)) {
			if part == ".." {
				return false
			}
		}
		configArg = filepath.Join(workingDir, configArg)
	}
	return configArg == config
}
