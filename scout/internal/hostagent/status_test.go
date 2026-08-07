package hostagent

import (
	"testing"
)

func TestStatusRoundTripsThroughTheFile(t *testing.T) {
	dir := t.TempDir()
	if err := WriteStatus(dir, Status{
		ProbeID: "p1", ServerURL: "https://vulna.example:8443", Connected: true,
	}); err != nil {
		t.Fatal(err)
	}

	status, err := ReadStatus(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !status.Connected || status.ProbeID != "p1" {
		t.Errorf("round trip lost fields: %+v", status)
	}
	// The build identity is stamped on write so the reader never has to know it.
	if status.Version == "" || status.UpdatedAt == "" {
		t.Errorf("build identity not published: %+v", status)
	}
}

func TestStatusBoundsAnOversizedError(t *testing.T) {
	dir := t.TempDir()
	huge := ""
	for range 100 {
		huge += "failure detail that keeps going and going. "
	}
	if err := WriteStatus(dir, Status{LastError: huge}); err != nil {
		t.Fatal(err)
	}

	status, err := ReadStatus(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(status.LastError) > maxStatusErrorLength {
		t.Errorf("error field is %d chars, unbounded", len(status.LastError))
	}
}

func TestReadStatusFailsWhenTheAgentHasNeverRun(t *testing.T) {
	// The tray relies on this to say "not running" rather than "disconnected".
	if _, err := ReadStatus(t.TempDir()); err == nil {
		t.Error("expected an error when no status file exists")
	}
}
