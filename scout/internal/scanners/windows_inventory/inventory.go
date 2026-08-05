// Package windows_inventory collects read-only Windows OS and installed-software
// inventory from the host the agent runs on.
//
// This is the local counterpart to the WinRM collector, which reaches a remote
// host from a Scout using stored administrator credentials. Running on the host
// removes that credential entirely, sees per-user installs a remote registry read
// misses, and works on a laptop that is not on the corporate network when a scan
// window opens.
//
// Collection and normalization are deliberately separate. A platform Collector
// does nothing but read raw values, and everything that decides what those values
// mean lives here, portable and unit-tested. That split is what makes the
// interesting logic testable on any machine rather than only on Windows.
package windows_inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/codebooker/vulna/scout/internal/policy"
)

// The orchestrator rejects an inventory payload above this size, so bound it here
// rather than uploading something that is certain to be refused.
const maxPackages = 50_000

// Field bounds mirror the orchestrator's inventory validation. Truncating here
// keeps a pathological registry value from failing the whole upload.
const (
	maxNameLength         = 512
	maxVersionLength      = 255
	maxPublisherLength    = 255
	maxProductKeyLength   = 255
	maxArchitectureLength = 64
)

// Architecture labels, matching the values the WinRM collector reports so both
// sources describe the same package the same way.
const (
	ArchX64 = "x64"
	ArchX86 = "x86"
)

// RawPackage is one installed-software entry exactly as a platform collector
// found it. No interpretation has happened yet.
type RawPackage struct {
	DisplayName    string
	DisplayVersion string
	Publisher      string
	// Windows records this as "YYYYMMDD", and frequently not at all.
	InstallDate string
	// Architecture of the registry view the entry came from.
	Architecture string
	// True for entries Windows itself hides from Add/Remove Programs: runtime
	// fragments, patch stubs, and installer bookkeeping.
	SystemComponent bool
}

// RawOS is the operating-system identity as the platform collector read it.
type RawOS struct {
	ProductName string
	// The marketing release ("23H2"), which is not a version number.
	DisplayVersion string
	MajorVersion   string
	MinorVersion   string
	CurrentBuild   string
	// Update Build Revision — the part that actually moves when patches install,
	// and the reason a build number alone cannot tell a patched host from an
	// unpatched one.
	UBR string
}

// Collector reads raw inventory from the host. Implementations are per-platform.
type Collector interface {
	Collect(ctx context.Context) (RawOS, []RawPackage, error)
}

// Package is a normalized entry in the uploaded payload. The field names are the
// orchestrator's inventory schema, shared with the SSH and WinRM collectors.
type Package struct {
	Name         string  `json:"name"`
	PackageKey   string  `json:"package_key"`
	Version      string  `json:"version"`
	Architecture string  `json:"architecture"`
	Publisher    *string `json:"publisher"`
	ProductKey   *string `json:"product_key"`
	InstallDate  *string `json:"install_date"`
}

// OperatingSystem is the normalized OS identity in the uploaded payload.
type OperatingSystem struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Payload is the document uploaded for an inventory job.
type Payload struct {
	OperatingSystem OperatingSystem `json:"operating_system"`
	Packages        []Package       `json:"packages"`
}

// NormalizeOS builds the OS identity from raw registry values.
//
// The version is assembled down to the UBR because that is the only field that
// distinguishes a fully patched release from an unpatched one; a bare build
// number makes those look identical.
func NormalizeOS(raw RawOS) OperatingSystem {
	name := strings.TrimSpace(raw.ProductName)
	if release := strings.TrimSpace(raw.DisplayVersion); release != "" && name != "" {
		name = name + " " + release
	}
	parts := make([]string, 0, 4)
	for _, part := range []string{raw.MajorVersion, raw.MinorVersion, raw.CurrentBuild, raw.UBR} {
		part = strings.TrimSpace(part)
		if part == "" {
			// A gap makes everything after it ambiguous, so stop rather than
			// emitting a version with a hole in it.
			break
		}
		parts = append(parts, part)
	}
	return OperatingSystem{
		Name:    truncate(name, maxNameLength),
		Version: truncate(strings.Join(parts, "."), maxVersionLength),
	}
}

// NormalizePackages turns raw registry entries into the uploaded package list.
//
// Entries without both a name and a version are dropped: without a version there
// is nothing to correlate against, and reporting one would add an asset row that
// can never become a finding. Hidden system components are dropped for the same
// reason Windows hides them — they are installer bookkeeping, not installed
// software. Duplicates across registry views collapse to one entry per
// name-and-architecture, which is the identity the orchestrator stores.
func NormalizePackages(raw []RawPackage) ([]Package, error) {
	packages := make([]Package, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, entry := range raw {
		if entry.SystemComponent {
			continue
		}
		name := strings.TrimSpace(entry.DisplayName)
		version := strings.TrimSpace(entry.DisplayVersion)
		if name == "" || version == "" {
			continue
		}
		architecture := strings.TrimSpace(entry.Architecture)
		if architecture == "" {
			architecture = "unknown"
		}
		key := strings.ToLower(name)
		identity := key + "\x00" + strings.ToLower(architecture)
		if _, duplicate := seen[identity]; duplicate {
			continue
		}
		seen[identity] = struct{}{}
		if len(packages) >= maxPackages {
			return nil, fmt.Errorf("host reports more than %d installed packages", maxPackages)
		}
		packages = append(packages, Package{
			Name:         truncate(name, maxNameLength),
			PackageKey:   truncate(key, maxNameLength),
			Version:      truncate(version, maxVersionLength),
			Architecture: truncate(architecture, maxArchitectureLength),
			Publisher:    optional(entry.Publisher, maxPublisherLength),
			// Deliberately the same value as the package key: it is the join key
			// for end-of-life records, and the WinRM collector already populates
			// it this way. Diverging would silently split one product's history.
			ProductKey:  optional(key, maxProductKeyLength),
			InstallDate: normalizeInstallDate(entry.InstallDate),
		})
	}
	return packages, nil
}

// normalizeInstallDate converts Windows' "YYYYMMDD" to an ISO date.
//
// The value is frequently absent, malformed, or a localized string; anything that
// is not an unambiguous date becomes nil rather than a guess.
func normalizeInstallDate(value string) *string {
	value = strings.TrimSpace(value)
	if len(value) != 8 {
		return nil
	}
	parsed, err := time.Parse("20060102", value)
	if err != nil {
		return nil
	}
	iso := parsed.Format("2006-01-02")
	return &iso
}

func optional(value string, limit int) *string {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	bounded := truncate(value, limit)
	return &bounded
}

// truncate bounds a string by runes, so a multi-byte value cannot be cut mid
// character and produce invalid UTF-8 in the uploaded JSON.
func truncate(value string, limit int) string {
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit])
}

// Build assembles the payload uploaded for an inventory job.
func Build(raw RawOS, rawPackages []RawPackage) (Payload, error) {
	packages, err := NormalizePackages(rawPackages)
	if err != nil {
		return Payload{}, err
	}
	return Payload{OperatingSystem: NormalizeOS(raw), Packages: packages}, nil
}

// Worker is the inventory Scanner run by a VulnaAgent.
type Worker struct {
	collector Collector
	timeout   time.Duration
}

// The collector reads local registry state; a host that cannot answer in this
// long is broken rather than slow.
const defaultTimeout = 2 * time.Minute

// NewWorker returns a worker using the host's platform collector.
func NewWorker() *Worker {
	return &Worker{collector: newPlatformCollector(), timeout: defaultTimeout}
}

// NewWorkerWithCollector is the injection point for tests and for release
// verification against a known Windows image.
func NewWorkerWithCollector(collector Collector) *Worker {
	return &Worker{collector: collector, timeout: defaultTimeout}
}

func (w *Worker) Stage() string { return "inventory" }

func (w *Worker) Name() string { return "windows_inventory" }

// Run collects local inventory and returns the payload to upload.
//
// The target is re-checked here even though signed policy already restricted this
// endpoint to its own host. The collector reads nothing from the target value —
// it always reads local state — so this is not a scope decision but a refusal to
// act on a job whose intent does not match what this code can do.
func (w *Worker) Run(ctx context.Context, job *policy.Job) ([]byte, error) {
	if err := requireSelfTarget(job.Targets); err != nil {
		return nil, err
	}
	collectCtx, cancel := context.WithTimeout(ctx, w.timeout)
	defer cancel()
	raw, rawPackages, err := w.collector.Collect(collectCtx)
	if err != nil {
		return nil, err
	}
	payload, err := Build(raw, rawPackages)
	if err != nil {
		return nil, err
	}
	return json.Marshal(payload)
}

// requireSelfTarget accepts exactly one loopback address.
func requireSelfTarget(targets []string) error {
	if len(targets) != 1 {
		return errors.New("local inventory requires exactly one target")
	}
	prefix, err := parseSingleAddress(targets[0])
	if err != nil {
		return err
	}
	if !prefix.IsLoopback() {
		return fmt.Errorf("local inventory cannot assess %s; it reads only this host", prefix)
	}
	return nil
}

func parseSingleAddress(target string) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(target); err == nil {
		return addr, nil
	}
	prefix, err := netip.ParsePrefix(target)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid inventory target %q", target)
	}
	if prefix.Bits() != prefix.Addr().BitLen() {
		return netip.Addr{}, fmt.Errorf("inventory target %q must be a single address", target)
	}
	return prefix.Addr(), nil
}
