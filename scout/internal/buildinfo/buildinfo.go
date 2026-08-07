// Package buildinfo exposes version metadata for the VulnaScout binary.
//
// The values are overridable at build time via -ldflags, e.g.:
//
//	go build -ldflags "-X github.com/codebooker/vulna/scout/internal/buildinfo.Commit=$(git rev-parse --short HEAD)"
package buildinfo

// These values are set at build time via -ldflags. The defaults keep local
// builds working without a build system.
var (
	// Version is the semantic version of the agent.
	Version = "0.1.0"
	// Commit is the git commit the binary was built from.
	Commit = "unknown"
	// Date is the build timestamp (RFC3339).
	Date = "unknown"
)

// String is the full build identity: version, commit, and build date.
//
// The commit matters more than it looks. Version alone is identical across every
// build between releases, so a binary that was never actually deployed reports the
// same string as the one that was — which makes "is the fix running?" impossible
// to answer from the outside.
func String() string {
	if Commit == "unknown" {
		return Version
	}
	if Date == "unknown" {
		return Version + " (" + Commit + ")"
	}
	return Version + " (" + Commit + ", " + Date + ")"
}

// Identity is the compact form reported to the orchestrator, so a fleet's actual
// build mix is visible centrally rather than assumed.
func Identity() string {
	if Commit == "unknown" {
		return Version
	}
	return Version + "+" + Commit
}
