package traymenu

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/codebooker/vulna/scout/internal/hostagent"
)

func TestConnectionTextDistinguishesNotRunningFromDisconnected(t *testing.T) {
	// These are different problems with different fixes — a stopped service versus
	// a reachability failure — so the tray must not collapse them into one word.
	cases := []struct {
		name string
		view View
		want string
	}{
		{"no status file", View{Err: errors.New("no such file")}, "not running"},
		{"running but unreachable", View{Status: hostagent.Status{Connected: false}}, "disconnected"},
		{"healthy", View{Status: hostagent.Status{Connected: true}}, "connected"},
		{
			"enrolled, not yet approved",
			View{Status: hostagent.Status{Connected: true, AwaitingApproval: true}},
			"awaiting approval",
		},
	}
	for _, c := range cases {
		if got := c.view.ConnectionText(); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestVersionTextIncludesTheCommit(t *testing.T) {
	// Version alone is identical across every build between releases, so without
	// the commit a stale agent is indistinguishable from a current one.
	v := View{Status: hostagent.Status{Version: "0.1.0", Commit: "5fde325"}}
	if got := v.VersionText(); got != "0.1.0 (5fde325)" {
		t.Errorf("VersionText() = %q", got)
	}

	unstamped := View{Status: hostagent.Status{Version: "0.1.0", Commit: "unknown"}}
	if got := unstamped.VersionText(); got != "0.1.0" {
		t.Errorf("unstamped VersionText() = %q", got)
	}
	if got := (View{}).VersionText(); got != "unknown" {
		t.Errorf("empty VersionText() = %q", got)
	}
}

func TestMenuSaysTheAgentIsNotRunningWhenThereIsNoStatus(t *testing.T) {
	lines := View{Err: errors.New("missing")}.MenuLines()

	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "not running") {
		t.Errorf("menu = %q", joined)
	}
	// A missing status file says nothing about version or connectivity, so the
	// menu must not invent either.
	if strings.Contains(joined, "Version:") {
		t.Errorf("menu should not claim a version it cannot know: %q", joined)
	}
}

func TestMenuShowsTheFactsAnOperatorNeeds(t *testing.T) {
	lines := View{Status: hostagent.Status{
		Connected:    true,
		Version:      "0.1.0",
		Commit:       "5fde325",
		ServerURL:    "https://vulna.example:8443",
		LastReportAt: time.Now().Add(-90 * time.Minute).UTC().Format(time.RFC3339),
	}}.MenuLines()

	joined := strings.Join(lines, "\n")
	for _, want := range []string{"connected", "0.1.0 (5fde325)", "vulna.example", "1 hr ago"} {
		if !strings.Contains(joined, want) {
			t.Errorf("menu missing %q:\n%s", want, joined)
		}
	}
}

func TestMenuHidesAStaleErrorOnceConnected(t *testing.T) {
	// An error from a connection that has since recovered is noise, and noise in a
	// status display is what makes people stop reading it.
	connected := View{Status: hostagent.Status{Connected: true, LastError: "dial tcp: timeout"}}
	if strings.Contains(strings.Join(connected.MenuLines(), "\n"), "Last error") {
		t.Error("a recovered agent should not still show its last error")
	}

	broken := View{Status: hostagent.Status{Connected: false, LastError: "dial tcp: timeout"}}
	if !strings.Contains(strings.Join(broken.MenuLines(), "\n"), "dial tcp: timeout") {
		t.Error("a disconnected agent should explain why")
	}
}

func TestMenuReportsQueuedResultsOnlyWhenSomethingIsQueued(t *testing.T) {
	idle := View{Status: hostagent.Status{Connected: true}}
	if strings.Contains(strings.Join(idle.MenuLines(), "\n"), "Queued") {
		t.Error("an empty queue should not be mentioned")
	}
	backed := View{Status: hostagent.Status{Connected: false, PendingUploads: 3}}
	if !strings.Contains(strings.Join(backed.MenuLines(), "\n"), "Queued results: 3") {
		t.Error("a backlog is worth surfacing — it means results are waiting")
	}
}

func TestRelativeTime(t *testing.T) {
	now := time.Date(2026, 8, 6, 12, 0, 0, 0, time.UTC)
	cases := map[string]string{
		now.Add(-30 * time.Second).Format(time.RFC3339): "just now",
		now.Add(-20 * time.Minute).Format(time.RFC3339): "20 min ago",
		now.Add(-3 * time.Hour).Format(time.RFC3339):    "3 hr ago",
		now.Add(-72 * time.Hour).Format(time.RFC3339):   "3 days ago",
		// Unparseable input is shown rather than hidden or guessed at.
		"not a timestamp": "not a timestamp",
	}
	for input, want := range cases {
		if got := RelativeTime(input, now); got != want {
			t.Errorf("RelativeTime(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestMenuShowsTheVerificationCodeWhileWaiting(t *testing.T) {
	view := View{Status: hostagent.Status{
		AwaitingApproval: true,
		VerificationCode: "7425-139A",
		Version:          "0.1.0",
	}}
	lines := view.MenuLines()
	if view.ConnectionText() != "awaiting approval" {
		t.Errorf("unexpected status %q", view.ConnectionText())
	}
	var found bool
	for _, line := range lines {
		if strings.Contains(line, "7425-139A") {
			found = true
		}
	}
	// On a machine installed by double-click, the tray is the only place this code
	// is legible. If it is missing, nobody can approve the machine.
	if !found {
		t.Errorf("verification code missing from menu: %q", lines)
	}
}

func TestMenuOmitsTheCodeOnceEnrolled(t *testing.T) {
	view := View{Status: hostagent.Status{Connected: true, Version: "0.1.0"}}
	for _, line := range view.MenuLines() {
		if strings.Contains(line, "Verification code") {
			t.Errorf("code shown after enrolment: %q", line)
		}
	}
}
