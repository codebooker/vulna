package hostagent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/codebooker/vulna/scout/internal/buildinfo"
)

// StatusFileName is where the running agent publishes what it is doing.
//
// A file rather than a pipe or a socket, deliberately. The tray companion runs as
// the logged-in user while the agent runs as LocalSystem, and the only thing the
// companion needs is to read a handful of facts. A file it can only read adds no
// surface: there is nothing for a standard user to send, and so nothing for a
// standard user to send that a privileged process would act on.
const StatusFileName = "status.json"

// Status is what the agent publishes about itself.
type Status struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuiltAt   string `json:"built_at"`
	ProbeID   string `json:"probe_id"`
	ServerURL string `json:"server_url"`
	// Whether the last heartbeat reached VulnaDash. This is the question the tray
	// exists to answer.
	Connected bool `json:"connected"`
	// Why the last attempt failed, when it did. Bounded, and never carries the
	// enrollment token or any credential — a status file is world-readable.
	LastError        string `json:"last_error,omitempty"`
	LastHeartbeatAt  string `json:"last_heartbeat_at,omitempty"`
	LastReportAt     string `json:"last_report_at,omitempty"`
	PendingUploads   int    `json:"pending_uploads"`
	AwaitingApproval bool   `json:"awaiting_approval"`
	// Set while an interactive enrolment request is waiting to be decided. The
	// code is what an administrator matches in VulnaDash, so the tray has to be
	// able to show it: on a machine installed by double-click, the tray is the
	// only place the person standing there can read it.
	VerificationCode string `json:"verification_code,omitempty"`
	UpdatedAt        string `json:"updated_at"`
}

// A failure message is truncated rather than trimmed to nothing, so an operator
// still sees the shape of the problem without the file growing without bound.
const maxStatusErrorLength = 300

// StatusPath is where the status file lives for a given state directory.
func StatusPath(stateDir string) string {
	return filepath.Join(stateDir, StatusFileName)
}

// WriteStatus publishes the agent's current state.
//
// Written atomically via a temporary file and a rename, because the companion
// polls it: a reader must never observe a half-written document, and a torn read
// would show the agent as disconnected when it is not.
func WriteStatus(stateDir string, status Status) error {
	status.Version = buildinfo.Version
	status.Commit = buildinfo.Commit
	status.BuiltAt = buildinfo.Date
	status.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if len(status.LastError) > maxStatusErrorLength {
		status.LastError = status.LastError[:maxStatusErrorLength]
	}

	encoded, err := json.MarshalIndent(status, "", "  ")
	if err != nil {
		return err
	}
	target := StatusPath(stateDir)
	temporary := target + ".tmp"
	// 0644: the companion runs as the logged-in user and has to read it. Nothing
	// here is a secret, and the agent's own state files keep their tighter modes.
	if err := os.WriteFile(temporary, encoded, 0o644); err != nil {
		return err
	}
	return os.Rename(temporary, target)
}

// ReadStatus loads the published status, for the tray companion.
func ReadStatus(stateDir string) (Status, error) {
	var status Status
	raw, err := os.ReadFile(StatusPath(stateDir))
	if err != nil {
		return status, err
	}
	if err := json.Unmarshal(raw, &status); err != nil {
		return status, err
	}
	return status, nil
}
