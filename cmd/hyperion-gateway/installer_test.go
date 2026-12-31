package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const repository = "../.."

func readSource(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repository, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// The installer downloads this Go release on machines without a recent one, so
// it has to keep up with go.mod.
func TestInstallerDownloadsAGoThatBuildsThisModule(t *testing.T) {
	script := readSource(t, "deploy/install.sh")
	pinned := regexp.MustCompile(`(?m)^go_version=(\d+\.\d+\.\d+)$`).FindStringSubmatch(script)
	required := regexp.MustCompile(`(?m)^go (\d+\.\d+(?:\.\d+)?)$`).FindStringSubmatch(readSource(t, "go.mod"))
	if pinned == nil || required == nil {
		t.Fatalf("pinned %v, required %v", pinned, required)
	}
	newest, err := exec.Command("sh", "-c", `printf '%s\n' "$1" "$2" | sort -V | tail -n 1`, "sh", pinned[1], required[1]).Output()
	if err != nil || strings.TrimSpace(string(newest)) != pinned[1] {
		t.Errorf("install.sh downloads Go %s, but go.mod requires %s", pinned[1], required[1])
	}
	if sums := regexp.MustCompile(`(?m)^go_sha256_(amd64|arm64)=[0-9a-f]{64}$`).FindAllString(script, -1); len(sums) != 2 {
		t.Errorf("checksums %q, want one for each architecture", sums)
	}
}

// Files with the marker are the installer's own. It replaces them on an upgrade
// and removes them on uninstall, so each one needs a different name from the
// files next to it: systemd reads only one of two drop-ins that share a name.
func TestInstallerUnitsAreMarkedAndDistinct(t *testing.T) {
	const marker = "# Managed by the Hyperion SGW/PGW installer."
	uninstall := readSource(t, "deploy/uninstall.sh")
	if !strings.Contains(readSource(t, "deploy/install.sh"), "marker='"+marker+"'") || !strings.Contains(uninstall, "'"+marker+"'") {
		t.Error("the scripts look for another marker")
	}
	seen := map[string]string{}
	for _, pattern := range []string{"deploy/one-command/*.service", "deploy/one-command/*.service.d/*.conf", "deploy/systemd/*.service.d/*.conf"} {
		files, err := filepath.Glob(filepath.Join(repository, pattern))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: %v, %v", pattern, files, err)
		}
		for _, file := range files {
			name := filepath.Base(file)
			ours := strings.Contains(file, "one-command")
			if ours && !strings.HasPrefix(readSource(t, strings.TrimPrefix(file, repository+"/")), marker+"\n") {
				t.Errorf("%s does not start with the marker", file)
			}
			if other, taken := seen[name]; taken && (ours || strings.Contains(other, "one-command")) {
				t.Errorf("%s and %s have the same name", file, other)
			}
			seen[name] = file
			if stem := strings.TrimSuffix(name, ".conf"); stem != name && !strings.Contains(uninstall, stem) {
				t.Errorf("uninstall.sh does not remove %s", file)
			}
		}
	}
}

func TestInstallerScriptsParse(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("needs bash")
	}
	for _, script := range []string{"deploy/install.sh", "deploy/uninstall.sh"} {
		if out, err := exec.Command(bash, "-n", filepath.Join(repository, script)).CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", script, err, out)
		}
	}
	// Piped into a shell, a cut-off download must not run anything.
	lines := strings.Split(strings.TrimSpace(readSource(t, "deploy/install.sh")), "\n")
	if last := lines[len(lines)-1]; last != `main "$@"` {
		t.Errorf("install.sh ends with %q", last)
	}
}
