package traymenu

import (
	"fmt"
	"time"

	"github.com/codebooker/vulna/scout/internal/hostagent"
)

// View is what the menu says, independent of how Windows draws it.
//
// Kept platform-neutral on purpose: the wording is the part with judgement in it
// — whether "disconnected" or "not running" is the honest description of a given
// state — and that belongs under test rather than behind a desktop.
type View struct {
	Status hostagent.Status
	// Err is set when the status file could not be read, which means the agent is
	// not running rather than merely disconnected.
	Err error
}

// ConnectionText answers the question the tray exists for, in one word.
func (v View) ConnectionText() string {
	switch {
	case v.Err != nil:
		return "not running"
	case v.Status.AwaitingApproval:
		return "awaiting approval"
	case v.Status.Connected:
		return "connected"
	default:
		return "disconnected"
	}
}

// VersionText identifies the running build.
//
// The commit is included because the version alone is identical across every
// build between releases: without it, a machine running a stale binary is
// indistinguishable from one running the current one.
func (v View) VersionText() string {
	if v.Status.Version == "" {
		return "unknown"
	}
	if v.Status.Commit == "" || v.Status.Commit == "unknown" {
		return v.Status.Version
	}
	return v.Status.Version + " (" + v.Status.Commit + ")"
}

// Tooltip is the hover text on the icon itself.
func (v View) Tooltip() string {
	return "Vulna Agent — " + v.ConnectionText()
}

// MenuLines is the informational body of the menu, in display order.
func (v View) MenuLines() []string {
	if v.Err != nil {
		return []string{
			"Status: agent not running",
			"The Vulna Agent service may be stopped.",
		}
	}
	lines := []string{
		"Status: " + v.ConnectionText(),
		"Version: " + v.VersionText(),
	}
	if v.Status.VerificationCode != "" {
		// The only reason this machine is not reporting yet, and the one thing the
		// person standing at it can act on. An installer that ran silently printed
		// this code nowhere else, so it goes directly under the status rather than
		// at the bottom of the list.
		lines = append(lines,
			"Verification code: "+v.Status.VerificationCode,
			"Approve this PC in VulnaDash to finish setup.",
		)
	}
	if v.Status.ServerURL != "" {
		lines = append(lines, "VulnaDash: "+v.Status.ServerURL)
	}
	if v.Status.LastReportAt != "" {
		lines = append(lines, "Last report: "+RelativeTime(v.Status.LastReportAt, time.Now()))
	} else {
		lines = append(lines, "Last report: none yet")
	}
	if v.Status.PendingUploads > 0 {
		lines = append(lines, fmt.Sprintf("Queued results: %d", v.Status.PendingUploads))
	}
	// Only worth surfacing when it explains the current state; a stale error from
	// a connection that has since recovered would just be noise.
	if !v.Status.Connected && v.Status.LastError != "" {
		lines = append(lines, "Last error: "+v.Status.LastError)
	}
	return lines
}

// RelativeTime renders a timestamp as an age, which is what someone glancing at a
// tray menu wants to know. An unparseable value is shown as-is rather than hidden.
func RelativeTime(stamp string, now time.Time) string {
	when, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		return stamp
	}
	elapsed := now.Sub(when)
	switch {
	case elapsed < time.Minute:
		return "just now"
	case elapsed < time.Hour:
		return fmt.Sprintf("%d min ago", int(elapsed.Minutes()))
	case elapsed < 48*time.Hour:
		return fmt.Sprintf("%d hr ago", int(elapsed.Hours()))
	default:
		return fmt.Sprintf("%d days ago", int(elapsed.Hours()/24))
	}
}
