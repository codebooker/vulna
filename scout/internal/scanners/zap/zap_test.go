package zap

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/codebooker/vulna/scout/internal/discovery"
	"github.com/codebooker/vulna/scout/internal/policy"
)

func zapJob(cfg map[string]any, targets []string) *policy.Job {
	return &policy.Job{
		JobID:    "j1",
		Targets:  targets,
		Workflow: []map[string]any{{"stage": "web", "plugin": "zap", "config": cfg}},
	}
}

func TestStageAndName(t *testing.T) {
	w := NewWorker()
	if w.Stage() != "web" || w.Name() != "zap" {
		t.Errorf("unexpected stage/name %s/%s", w.Stage(), w.Name())
	}
}

func TestNewWorkerDoesNotImposeInvocationDeadline(t *testing.T) {
	w := NewWorker()
	runCtx, cancel := w.runContext(context.Background())
	defer cancel()
	if deadline, ok := runCtx.Deadline(); ok {
		t.Fatalf("default ZAP worker imposed a hidden invocation deadline: %s", deadline)
	}

	w.Timeout = 50 * time.Millisecond
	runCtx, cancel = w.runContext(context.Background())
	defer cancel()
	if _, ok := runCtx.Deadline(); !ok {
		t.Fatal("explicit ZAP timeout override was not applied")
	}
}

func TestBuildArgs(t *testing.T) {
	args := BuildArgs("/tmp/plan.yaml", "/tmp/zap-home")
	if !slices.Equal(
		args,
		[]string{"-dir", "/tmp/zap-home", "-cmd", "-autorun", "/tmp/plan.yaml"},
	) {
		t.Errorf("unexpected args: %v", args)
	}
}

func TestTargetsForUsesOnlyDiscoveredHTTPServices(t *testing.T) {
	w := NewWorker()
	got := w.TargetsFor([]discovery.Endpoint{
		{IP: "10.20.0.5", Port: 80, Transport: "tcp", HTTP: true},
		{IP: "10.20.0.5", Port: 443, Transport: "tcp", HTTP: true, TLS: true},
		{IP: "10.20.0.5", Port: 443, Transport: "tcp", HTTP: true, TLS: true},
		{IP: "10.20.0.6", Port: 22, Transport: "tcp", Service: "ssh"},
		{IP: "10.20.0.7", Port: 80, Transport: "udp", HTTP: true},
	})
	want := []string{"http://10.20.0.5:80", "https://10.20.0.5:443"}
	if !slices.Equal(got, want) {
		t.Errorf("TargetsFor = %v, want %v", got, want)
	}
}

func TestScopeFromConfig(t *testing.T) {
	cfg := map[string]any{
		"profile":    "limited_active",
		"start_urls": []any{"http://10.20.0.5/", "http://10.20.0.5/app"},
		"max_depth":  float64(3),
	}
	scope, err := scopeFromConfig(cfg, []string{"10.20.0.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	if scope.Profile != ProfileLimitedActive {
		t.Errorf("profile=%q", scope.Profile)
	}
	if !slices.Equal(scope.InScopeHosts, []string{"10.20.0.5"}) {
		t.Errorf("in-scope hosts=%v (should dedupe to the single host)", scope.InScopeHosts)
	}
	if scope.MaxDepth != 3 {
		t.Errorf("max_depth not read from config: %d", scope.MaxDepth)
	}
	if scope.MaxChildren != defaultMaxChildren {
		t.Errorf("missing max_children should default: %d", scope.MaxChildren)
	}
	// Safe excludes are always applied.
	if len(scope.ExcludeURLs) == 0 {
		t.Error("expected default safe exclude URLs")
	}
}

func TestScopeFromConfigRejectsOutOfScopeStartURL(t *testing.T) {
	cfg := map[string]any{"start_urls": []any{"http://10.99.0.5/"}}
	if _, err := scopeFromConfig(cfg, []string{"10.20.0.0/24"}); err == nil {
		t.Error("a start URL whose IP is outside the approved scope must be rejected")
	}
}

func TestScopeFromConfigRejectsDNSNames(t *testing.T) {
	cfg := map[string]any{"start_urls": []any{"http://rebind.example/"}}
	if _, err := scopeFromConfig(cfg, []string{"10.20.0.0/24"}); err == nil {
		t.Error("a DNS hostname must be rejected until address pinning is implemented")
	}
}

func TestRunNoZapStageIsNoOp(t *testing.T) {
	job := &policy.Job{
		JobID:    "j1",
		Targets:  []string{"10.20.0.5"},
		Workflow: []map[string]any{{"stage": "discovery", "plugin": "nmap", "config": map[string]any{}}},
	}
	out, err := NewWorker().Run(context.Background(), job)
	if err != nil {
		t.Fatalf("no zap stage should be a no-op, got %v", err)
	}
	if out != nil {
		t.Errorf("expected no output, got %d bytes", len(out))
	}
}

func TestRunAutoDiscoveryWithNoWebEndpointsIsNoOp(t *testing.T) {
	w := &Worker{Binary: "definitely-not-a-real-binary-xyz"}
	job := zapJob(
		map[string]any{"profile": "passive_baseline", "auto_discover": true},
		[]string{"10.20.0.0/24"},
	)
	out, err := w.Run(context.Background(), job)
	if err != nil || out != nil {
		t.Fatalf("empty automatic web stage should be a no-op, got output=%q err=%v", out, err)
	}
}

func TestRunAutoDiscoveryValidatesDerivedURLAgainstSignedScope(t *testing.T) {
	w := &Worker{Binary: "definitely-not-a-real-binary-xyz"}
	job := zapJob(
		map[string]any{"profile": "passive_baseline", "auto_discover": true},
		[]string{"http://10.99.0.5:80"},
	)
	job.ScopeTargets = []string{"10.20.0.0/24"}
	if _, err := w.Run(context.Background(), job); err == nil {
		t.Fatal("an automatically derived out-of-scope URL must be rejected before running ZAP")
	}
}

func TestRunFailsWithMissingBinary(t *testing.T) {
	w := &Worker{Binary: "definitely-not-a-real-binary-xyz"}
	cfg := map[string]any{"profile": "passive_baseline", "start_urls": []any{"http://10.20.0.5/"}}
	out, err := w.Run(context.Background(), zapJob(cfg, []string{"10.20.0.5"}))
	if err == nil {
		t.Fatal("expected an error when the zap binary is missing")
	}
	if out != nil {
		t.Errorf("expected no output on failure, got %d bytes", len(out))
	}
}

func TestRunPassesWritableDisposableHome(t *testing.T) {
	t.Setenv("VULNA_SCANNER_SANDBOX_HELPER", "")
	binary := filepath.Join(t.TempDir(), "fake-zap")
	script := `#!/bin/sh
home=
plan=
while [ "$#" -gt 0 ]; do
  case "$1" in
    -dir) home="$2"; shift 2 ;;
    -autorun) plan="$2"; shift 2 ;;
    *) shift ;;
  esac
done
[ -n "$home" ] && [ -d "$home" ] || exit 9
case "$home" in
  /tmp/vulnascout-zap-*/home) ;;
  *) exit 10 ;;
esac
printf '{"site":[]}' > "$(dirname "$plan")/zap-report.json"
`
	if err := os.WriteFile(binary, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	w := &Worker{Binary: binary}
	cfg := map[string]any{
		"profile": "passive_baseline", "start_urls": []any{"http://10.20.0.5/"},
	}
	out, err := w.Run(context.Background(), zapJob(cfg, []string{"10.20.0.5"}))
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != `{"site":[]}` {
		t.Fatalf("report = %q", out)
	}
}

func writeFakeZapResult(t *testing.T, report string, exitCode int) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "fake-zap")
	script := `#!/bin/sh
plan=
while [ "$#" -gt 0 ]; do
  case "$1" in
    -autorun) plan="$2"; shift 2 ;;
    *) shift ;;
  esac
done
cat > "$(dirname "$plan")/zap-report.json" <<'REPORT_EOF'
` + report + `
REPORT_EOF
echo 'Job spider failed to access URL http://10.20.0.5:80 : Read timed out' >&2
exit ` + strconv.Itoa(exitCode) + `
`
	if err := os.WriteFile(binary, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return binary
}

func TestPassiveRunKeepsValidReportWhenEndpointsFail(t *testing.T) {
	t.Setenv("VULNA_SCANNER_SANDBOX_HELPER", "")
	report := `{"site":[]}`
	w := &Worker{Binary: writeFakeZapResult(t, report, 1)}
	cfg := map[string]any{
		"profile": ProfilePassiveBaseline, "start_urls": []any{"http://10.20.0.5/"},
	}
	out, err := w.Run(context.Background(), zapJob(cfg, []string{"10.20.0.5"}))
	if err != nil {
		t.Fatalf("passive report with endpoint errors should remain usable: %v", err)
	}
	if string(out) != report+"\n" {
		t.Fatalf("report = %q, want %q", out, report)
	}
}

func TestLimitedActiveRunRetainsFatalScannerErrors(t *testing.T) {
	t.Setenv("VULNA_SCANNER_SANDBOX_HELPER", "")
	w := &Worker{Binary: writeFakeZapResult(t, `{"site":[]}`, 1)}
	cfg := map[string]any{
		"profile": ProfileLimitedActive, "start_urls": []any{"http://10.20.0.5/"},
	}
	out, err := w.Run(context.Background(), zapJob(cfg, []string{"10.20.0.5"}))
	if err == nil {
		t.Fatal("limited-active ZAP error must remain fatal")
	}
	if len(out) == 0 {
		t.Fatal("partial active report should remain available for ingestion")
	}
}

func TestPassiveRunRejectsMalformedPartialReport(t *testing.T) {
	t.Setenv("VULNA_SCANNER_SANDBOX_HELPER", "")
	w := &Worker{Binary: writeFakeZapResult(t, `{"site":`, 1)}
	cfg := map[string]any{
		"profile": ProfilePassiveBaseline, "start_urls": []any{"http://10.20.0.5/"},
	}
	if _, err := w.Run(
		context.Background(), zapJob(cfg, []string{"10.20.0.5"}),
	); err == nil {
		t.Fatal("malformed passive report must not turn a scanner error into success")
	}
}

func TestRunRejectsMalformedReportOnCleanExit(t *testing.T) {
	t.Setenv("VULNA_SCANNER_SANDBOX_HELPER", "")
	w := &Worker{Binary: writeFakeZapResult(t, `null`, 0)}
	cfg := map[string]any{
		"profile": ProfilePassiveBaseline, "start_urls": []any{"http://10.20.0.5/"},
	}
	if _, err := w.Run(
		context.Background(), zapJob(cfg, []string{"10.20.0.5"}),
	); err == nil {
		t.Fatal("clean process exit with a malformed report must fail")
	}
}

func TestRunRejectsOutOfScopeBeforeExec(t *testing.T) {
	w := &Worker{Binary: "definitely-not-a-real-binary-xyz"}
	cfg := map[string]any{"profile": "passive_baseline", "start_urls": []any{"http://10.99.0.5/"}}
	if _, err := w.Run(context.Background(), zapJob(cfg, []string{"10.20.0.0/24"})); err == nil {
		t.Error("an out-of-scope start URL must be rejected before running zap")
	}
}
