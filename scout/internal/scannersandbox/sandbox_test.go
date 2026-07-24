package scannersandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrepareWorkspaceSeedsPackagedNucleiIgnore(t *testing.T) {
	config := t.TempDir()
	templates := t.TempDir()
	workspace := t.TempDir()
	if err := os.MkdirAll(filepath.Join(config, "nuclei"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(config, "nuclei", ".templates-config.json"),
		[]byte(`{"nuclei-templates-directory":"/opt/nuclei-templates"}`),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	want := []byte("tags:\n  - dos\nfiles:\n  - weak-template.yaml\n")
	if err := os.WriteFile(filepath.Join(templates, nucleiIgnoreFile), want, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", config)
	t.Setenv(nucleiTemplatesEnv, templates)

	if err := prepareWorkspace(workspace); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(workspace, ".config", "nuclei", nucleiIgnoreFile)
	got, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("ignore policy = %q, want %q", got, want)
	}
	info, err := os.Stat(destination)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("ignore policy mode = %o, want 600", info.Mode().Perm())
	}
}

func TestWorkspaceProvidesDisposableJavaPreferences(t *testing.T) {
	workspace := t.TempDir()
	if err := prepareWorkspace(workspace); err != nil {
		t.Fatal(err)
	}
	userRoot := filepath.Join(workspace, "home", ".java", ".userPrefs")
	systemRoot := filepath.Join(workspace, "home", ".java", ".systemPrefs")
	for _, root := range []string{userRoot, systemRoot} {
		info, err := os.Stat(root)
		if err != nil {
			t.Fatal(err)
		}
		if !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Fatalf("Java preferences root %q mode = %v, want directory 0700", root, info.Mode())
		}
	}

	environment := sandboxEnvironment(
		[]string{"PATH=/usr/bin", "HOME=/var/lib/vulna", "JAVA_TOOL_OPTIONS=-Xmx512m"},
		workspace,
	)
	javaOptions := environmentValue(environment, "JAVA_TOOL_OPTIONS")
	for _, want := range []string{
		"-Xmx512m",
		"-Duser.home=" + filepath.Join(workspace, "home"),
		"-Djava.util.prefs.userRoot=" + userRoot,
		"-Djava.util.prefs.systemRoot=" + systemRoot,
	} {
		if !strings.Contains(javaOptions, want) {
			t.Errorf("JAVA_TOOL_OPTIONS missing %q: %q", want, javaOptions)
		}
	}
	count := 0
	for _, entry := range environment {
		if strings.HasPrefix(entry, "JAVA_TOOL_OPTIONS=") {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("JAVA_TOOL_OPTIONS entries = %d, want 1: %v", count, environment)
	}
}
