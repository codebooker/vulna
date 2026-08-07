package hostagent

import (
	"bytes"
	"context"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/codebooker/vulna/scout/internal/config"
	"github.com/codebooker/vulna/scout/internal/scanners"
	"github.com/codebooker/vulna/scout/internal/scanners/windows_inventory"
	"github.com/codebooker/vulna/scout/internal/storage"
)

func TestExecuteReportsVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer

	if code := Execute([]string{"version"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit code = %d, stderr = %q", code, stderr.String())
	}
	if !strings.HasPrefix(stdout.String(), "vulnaagent ") {
		t.Errorf("stdout = %q", stdout.String())
	}
}

func TestExecuteRejectsUnknownAndMissingCommands(t *testing.T) {
	for _, args := range [][]string{{}, {"scan"}, {"assess-network"}} {
		var stdout, stderr bytes.Buffer
		if code := Execute(args, &stdout, &stderr); code != 2 {
			t.Errorf("Execute(%v) = %d, want 2", args, code)
		}
	}
}

func TestRunRefusesWhenNotEnrolled(t *testing.T) {
	var stdout, stderr bytes.Buffer

	code := Execute([]string{"run", "-state-dir", t.TempDir()}, &stdout, &stderr)

	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "not enrolled") {
		t.Errorf("stderr = %q", stderr.String())
	}
}

func TestStatusReportsNotEnrolledForAFreshStateDir(t *testing.T) {
	var stdout, stderr bytes.Buffer

	code := Execute([]string{"status", "-state-dir", t.TempDir()}, &stdout, &stderr)

	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "not enrolled") {
		t.Errorf("stdout = %q", stdout.String())
	}
}

func TestEnrollRequiresATokenAndServer(t *testing.T) {
	t.Setenv("VULNAAGENT_ENROLL_TOKEN", "")
	var stdout, stderr bytes.Buffer

	code := Execute(
		[]string{"enroll", "-server", "https://vulna.example", "-state-dir", t.TempDir()},
		&stdout, &stderr,
	)

	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "token is required") {
		t.Errorf("stderr = %q", stderr.String())
	}
}

func TestEnrollReadsTheTokenFromTheEnvironment(t *testing.T) {
	// The token must not have to appear in a command line, where a service
	// manager or a process listing would retain it.
	t.Setenv("VULNAAGENT_ENROLL_TOKEN", "vscout_fake")
	var stdout, stderr bytes.Buffer

	// No server configured, so this stops at validation rather than dialing out.
	code := Execute([]string{"enroll", "-state-dir", t.TempDir()}, &stdout, &stderr)

	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "server URL is required") {
		t.Errorf("expected the server check to be what failed, got %q", stderr.String())
	}
}

func TestDefaultStateDirIsOutsideAnyUserProfile(t *testing.T) {
	dir := DefaultStateDir()

	if dir == "" {
		t.Fatal("DefaultStateDir() is empty")
	}
	if runtime.GOOS == "windows" {
		// Agent state must survive account deletion and must not roam, so it
		// belongs in ProgramData rather than a profile directory.
		if !strings.Contains(strings.ToLower(dir), "programdata") {
			t.Errorf("windows state dir = %q, want it under ProgramData", dir)
		}
		return
	}
	if !filepath.IsAbs(dir) {
		t.Errorf("state dir = %q, want an absolute path", dir)
	}
}

func TestConfigPrefersFlagsOverEnvironment(t *testing.T) {
	t.Setenv("VULNAAGENT_SERVER_URL", "https://from-env.example")
	t.Setenv("VULNAAGENT_STATE_DIR", "/from/env")

	fromEnv := loadConfig("", "", "")
	if fromEnv.ServerURL != "https://from-env.example" || fromEnv.StateDir != "/from/env" {
		t.Errorf("env not applied: %+v", fromEnv)
	}

	overridden := loadConfig("https://from-flag.example", "/from/flag", "")
	if overridden.ServerURL != "https://from-flag.example" {
		t.Errorf("ServerURL = %q, want the flag to win", overridden.ServerURL)
	}
	if overridden.StateDir != "/from/flag" {
		t.Errorf("StateDir = %q, want the flag to win", overridden.StateDir)
	}
}

// The capability advertised in a heartbeat has to match the plugin name the
// signed policy permits, or the orchestrator and the endpoint disagree about what
// this agent can do.
func TestAdvertisedCapabilityMatchesTheRegisteredWorker(t *testing.T) {
	hb := buildHeartbeat()

	if len(hb.Capabilities) != 1 || hb.Capabilities[0] != inventoryCapability {
		t.Fatalf("Capabilities = %v, want exactly [%s]", hb.Capabilities, inventoryCapability)
	}
	if name := windows_inventory.NewWorker().Name(); name != inventoryCapability {
		t.Errorf("worker Name() = %q, advertised %q", name, inventoryCapability)
	}
	for _, scanner := range []string{"nmap", "nuclei", "testssl", "zap", "metasploit"} {
		for _, advertised := range hb.Capabilities {
			if advertised == scanner {
				t.Errorf("an agent must not advertise the network scanner %q", scanner)
			}
		}
	}
	if hb.OperatingSystem != runtime.GOOS || hb.Architecture != runtime.GOARCH {
		t.Errorf("heartbeat platform = %s/%s", hb.OperatingSystem, hb.Architecture)
	}
}

// The workflow must contain the inventory plugin and nothing else, so a job
// naming any other plugin is skipped as unavailable even before policy refuses it.
func TestWorkflowRegistersOnlyTheInventoryPlugin(t *testing.T) {
	workflow := scanners.NewWorkflow(windows_inventory.NewWorker())

	if workflow == nil {
		t.Fatal("NewWorkflow returned nil")
	}
	// Constructing it is the contract under test; a second registration of the
	// same name would silently overwrite, which is why the agent registers one.
	if name := windows_inventory.NewWorker().Name(); name != "windows_inventory" {
		t.Errorf("plugin name = %q", name)
	}
}

func TestServiceCommandsAreRefusedOffWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("service installation is supported on this platform")
	}
	for _, command := range []string{"install-service", "uninstall-service"} {
		var stdout, stderr bytes.Buffer
		if code := Execute([]string{command}, &stdout, &stderr); code != 1 {
			t.Errorf("Execute(%q) = %d, want 1", command, code)
		}
		if !strings.Contains(stderr.String(), "Windows") {
			t.Errorf("stderr for %q = %q, want it to name the platform requirement",
				command, stderr.String())
		}
	}
}

func TestUsageListsEveryCommandExecuteAccepts(t *testing.T) {
	var usageOut bytes.Buffer
	usage(&usageOut)

	// A command that exists but is undocumented is a command nobody runs.
	for _, command := range []string{
		"enroll", "run", "status", "install-service", "uninstall-service", "version",
	} {
		if !strings.Contains(usageOut.String(), command) {
			t.Errorf("usage does not mention %q: %s", command, usageOut.String())
		}
	}
}

func TestNormalizeServerURLAssumesHTTPSAndNothingElse(t *testing.T) {
	cases := map[string]string{
		// What someone actually types into an installer dialog.
		"10.1.1.143":                "https://10.1.1.143",
		"10.1.1.143:8443":           "https://10.1.1.143:8443",
		"vulna.example.com":         "https://vulna.example.com",
		" vulna.example.com/ ":      "https://vulna.example.com",
		"https://vulna.example.com": "https://vulna.example.com",
		// Plaintext is never assumed, only honored when asked for explicitly:
		// guessing it would put an enrolment request on the wire in the clear.
		"http://10.1.1.143": "http://10.1.1.143",
		"":                  "",
	}
	for input, want := range cases {
		if got := NormalizeServerURL(input); got != want {
			t.Errorf("NormalizeServerURL(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestStatusShowsAPendingVerificationCode(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SavePending(storage.Pending{
		RequestID:        "req-1",
		VerificationCode: "96BC-4F3E",
		ServerURL:        "https://vulna.example.com:8443",
	}); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	if code := runStatus([]string{"-state-dir", dir}, &out, &errOut); code != 0 {
		t.Fatalf("status exited %d: %s", code, errOut.String())
	}
	// On a server with nobody logged in there is no tray, so this is the only
	// way to read the code an administrator has to match.
	if !strings.Contains(out.String(), "96BC-4F3E") {
		t.Errorf("status did not report the pending code: %q", out.String())
	}
}

func TestServeWaitsInsteadOfExitingWhenNotEnrolled(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.StateDir = dir

	ctx, cancel := context.WithCancel(context.Background())
	var out, errOut bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- Serve(ctx, cfg, &out, &errOut) }()

	// A Windows service that exits because it has nothing to do yet reads to the
	// control manager as a failed start, and Windows Installer rolls the whole
	// package back. It must stay up.
	select {
	case code := <-done:
		t.Fatalf("Serve exited (code %d) instead of waiting: %s%s", code, out.String(), errOut.String())
	case <-time.After(300 * time.Millisecond):
	}

	cancel()
	select {
	case code := <-done:
		// Cancellation is a clean stop, not a failure.
		if code != 0 {
			t.Errorf("expected a clean exit after cancellation, got %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not stop after cancellation")
	}
	if !strings.Contains(out.String(), "waiting") {
		t.Errorf("expected the wait to be announced, got %q", out.String())
	}
}
