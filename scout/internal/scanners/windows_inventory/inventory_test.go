package windows_inventory

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/codebooker/vulna/scout/internal/policy"
)

type fakeCollector struct {
	os       RawOS
	packages []RawPackage
	err      error
}

func (f *fakeCollector) Collect(context.Context) (RawOS, []RawPackage, error) {
	return f.os, f.packages, f.err
}

func TestNormalizeOSIncludesTheUpdateBuildRevision(t *testing.T) {
	got := NormalizeOS(RawOS{
		ProductName:    "Windows 11 Pro",
		DisplayVersion: "23H2",
		MajorVersion:   "10",
		MinorVersion:   "0",
		CurrentBuild:   "22631",
		UBR:            "3737",
	})

	if got.Name != "Windows 11 Pro 23H2" {
		t.Errorf("Name = %q", got.Name)
	}
	// The UBR is the whole point: without it a patched and an unpatched 22631
	// are indistinguishable.
	if got.Version != "10.0.22631.3737" {
		t.Errorf("Version = %q, want 10.0.22631.3737", got.Version)
	}
}

func TestNormalizeOSStopsAtTheFirstMissingComponent(t *testing.T) {
	// Without a minor version, "10.22631" would misrepresent the build as the
	// minor. Truncating is honest; interpolating is not.
	got := NormalizeOS(RawOS{
		ProductName:  "Windows Server 2022",
		MajorVersion: "10",
		CurrentBuild: "20348",
		UBR:          "2402",
	})

	if got.Version != "10" {
		t.Errorf("Version = %q, want 10", got.Version)
	}
	if got.Name != "Windows Server 2022" {
		t.Errorf("Name = %q", got.Name)
	}
}

func TestNormalizePackagesDropsEntriesThatCannotBeCorrelated(t *testing.T) {
	packages, err := NormalizePackages([]RawPackage{
		{DisplayName: "Google Chrome", DisplayVersion: "120.0.6099.109", Architecture: ArchX64},
		// No version: nothing to match a CVE range against.
		{DisplayName: "Some Tool", DisplayVersion: "", Architecture: ArchX64},
		// No name at all.
		{DisplayName: "", DisplayVersion: "1.0", Architecture: ArchX64},
		// Hidden from Add/Remove Programs: installer bookkeeping, not software.
		{
			DisplayName:     "Update for Windows",
			DisplayVersion:  "1.0",
			Architecture:    ArchX64,
			SystemComponent: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if len(packages) != 1 {
		t.Fatalf("got %d packages, want 1: %+v", len(packages), packages)
	}
	if packages[0].Name != "Google Chrome" {
		t.Errorf("Name = %q", packages[0].Name)
	}
}

func TestNormalizePackagesLowercasesKeysAndKeepsDisplayName(t *testing.T) {
	packages, err := NormalizePackages([]RawPackage{
		{
			DisplayName:    "Google Chrome",
			DisplayVersion: "120.0.6099.109",
			Publisher:      "Google LLC",
			Architecture:   ArchX64,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	got := packages[0]
	if got.Name != "Google Chrome" {
		t.Errorf("Name = %q, want the display name preserved", got.Name)
	}
	if got.PackageKey != "google chrome" {
		t.Errorf("PackageKey = %q", got.PackageKey)
	}
	// product_key is the end-of-life join key and must match what the WinRM
	// collector emits, or one product's history splits in two.
	if got.ProductKey == nil || *got.ProductKey != "google chrome" {
		t.Errorf("ProductKey = %v", got.ProductKey)
	}
	if got.Publisher == nil || *got.Publisher != "Google LLC" {
		t.Errorf("Publisher = %v", got.Publisher)
	}
}

func TestNormalizePackagesKeepsBothArchitecturesOfOneProduct(t *testing.T) {
	packages, err := NormalizePackages([]RawPackage{
		{DisplayName: "7-Zip", DisplayVersion: "23.01", Architecture: ArchX64},
		{DisplayName: "7-Zip", DisplayVersion: "23.01", Architecture: ArchX86},
		// An exact duplicate within one view collapses.
		{DisplayName: "7-Zip", DisplayVersion: "23.01", Architecture: ArchX64},
	})
	if err != nil {
		t.Fatal(err)
	}

	if len(packages) != 2 {
		t.Fatalf("got %d packages, want 2 (one per architecture)", len(packages))
	}
	arches := map[string]bool{packages[0].Architecture: true, packages[1].Architecture: true}
	if !arches[ArchX64] || !arches[ArchX86] {
		t.Errorf("architectures = %v", arches)
	}
}

func TestNormalizePackagesDefaultsUnknownArchitecture(t *testing.T) {
	packages, err := NormalizePackages([]RawPackage{
		{DisplayName: "Mystery App", DisplayVersion: "2.0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if packages[0].Architecture != "unknown" {
		t.Errorf("Architecture = %q, want unknown", packages[0].Architecture)
	}
}

func TestNormalizeInstallDateOnlyAcceptsUnambiguousDates(t *testing.T) {
	cases := map[string]string{
		"20240115": "2024-01-15",
		"":         "",
		"2024":     "",
		"15/01/24": "",
		// Well-formed length but not a real date.
		"20241332": "",
		// A localized string of the right length must not be guessed at.
		"Jan 2024": "",
	}
	for input, want := range cases {
		got := normalizeInstallDate(input)
		if want == "" {
			if got != nil {
				t.Errorf("normalizeInstallDate(%q) = %q, want nil", input, *got)
			}
			continue
		}
		if got == nil || *got != want {
			t.Errorf("normalizeInstallDate(%q) = %v, want %q", input, got, want)
		}
	}
}

func TestNormalizePackagesBoundsOversizedFieldsWithoutCorruptingUTF8(t *testing.T) {
	// A multi-byte name longer than the limit must be cut on a rune boundary, or
	// the uploaded JSON is invalid and the whole inventory is rejected.
	long := strings.Repeat("é", maxNameLength+50)
	packages, err := NormalizePackages([]RawPackage{
		{DisplayName: long, DisplayVersion: "1.0", Architecture: ArchX64},
	})
	if err != nil {
		t.Fatal(err)
	}

	name := packages[0].Name
	if len([]rune(name)) != maxNameLength {
		t.Errorf("name rune length = %d, want %d", len([]rune(name)), maxNameLength)
	}
	encoded, err := json.Marshal(packages[0])
	if err != nil {
		t.Fatalf("bounded package must still marshal: %v", err)
	}
	if !json.Valid(encoded) {
		t.Error("bounded package produced invalid JSON")
	}
}

func TestBuildProducesTheOrchestratorsInventorySchema(t *testing.T) {
	payload, err := Build(
		RawOS{
			ProductName: "Windows 11 Pro", MajorVersion: "10", MinorVersion: "0",
			CurrentBuild: "22631", UBR: "3737",
		},
		[]RawPackage{{
			DisplayName: "Google Chrome", DisplayVersion: "120.0.6099.109",
			Publisher: "Google LLC", InstallDate: "20240115", Architecture: ArchX64,
		}},
	)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}

	// Decode as the orchestrator does, keyed by the field names it validates.
	var decoded struct {
		OperatingSystem struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"operating_system"`
		Packages []map[string]any `json:"packages"`
	}
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.OperatingSystem.Version != "10.0.22631.3737" {
		t.Errorf("operating_system.version = %q", decoded.OperatingSystem.Version)
	}
	if len(decoded.Packages) != 1 {
		t.Fatalf("packages = %d", len(decoded.Packages))
	}
	for _, field := range []string{
		"name", "package_key", "version", "architecture",
		"publisher", "product_key", "install_date",
	} {
		if _, ok := decoded.Packages[0][field]; !ok {
			t.Errorf("package is missing the %q field the orchestrator reads", field)
		}
	}
}

func TestRunRefusesAnyTargetButThisHost(t *testing.T) {
	worker := NewWorkerWithCollector(&fakeCollector{
		os:       RawOS{ProductName: "Windows 11 Pro", MajorVersion: "10", MinorVersion: "0"},
		packages: []RawPackage{{DisplayName: "App", DisplayVersion: "1.0"}},
	})

	if _, err := worker.Run(context.Background(), &policy.Job{
		Targets: []string{"127.0.0.1/32"},
	}); err != nil {
		t.Fatalf("own host should be accepted: %v", err)
	}

	refused := [][]string{
		{"10.0.0.5"},
		{"192.168.1.0/24"},
		{"127.0.0.0/8"},
		{},
		{"127.0.0.1", "10.0.0.5"},
	}
	for _, targets := range refused {
		if _, err := worker.Run(context.Background(), &policy.Job{Targets: targets}); err == nil {
			t.Errorf("Run(%v) = nil, want refusal", targets)
		}
	}
}

func TestRunPropagatesCollectorFailure(t *testing.T) {
	worker := NewWorkerWithCollector(&fakeCollector{err: errors.New("registry unavailable")})

	_, err := worker.Run(context.Background(), &policy.Job{Targets: []string{"127.0.0.1/32"}})

	if err == nil || !strings.Contains(err.Error(), "registry unavailable") {
		t.Errorf("err = %v, want the collector failure surfaced", err)
	}
}

func TestWorkerIdentifiesItselfAsTheInventoryPlugin(t *testing.T) {
	worker := NewWorker()
	// These two strings are matched against the signed policy allowlist and the
	// signed job workflow, so they are a wire contract, not a label.
	if worker.Stage() != "inventory" {
		t.Errorf("Stage() = %q", worker.Stage())
	}
	if worker.Name() != "windows_inventory" {
		t.Errorf("Name() = %q", worker.Name())
	}
}

// The package must build and its logic must be testable on any host, so the
// non-Windows collector has to fail cleanly rather than panic.
func TestPlatformCollectorIsHonestAboutUnsupportedHosts(t *testing.T) {
	_, _, err := newPlatformCollector().Collect(context.Background())
	if err != nil && !strings.Contains(err.Error(), "Windows") {
		t.Errorf("unexpected error text: %v", err)
	}
}
