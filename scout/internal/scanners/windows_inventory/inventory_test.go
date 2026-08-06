package windows_inventory

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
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

func TestCompareVersionsOrdersNumericSegmentsNumerically(t *testing.T) {
	cases := []struct {
		left, right string
		want        int
	}{
		// A lexical compare gets this backwards, which is the whole point.
		{"120.0.6099.109", "120.0.6099.1090", -1},
		{"9.0", "10.0", -1},
		{"1.2.3", "1.2.3", 0},
		{"2.0", "1.9.9", 1},
		// A shared prefix with more segments is the later release.
		{"1.2", "1.2.1", -1},
		// Non-numeric segments fall back to a string compare rather than panic.
		{"1.0-beta", "1.0-rc", -1},
		{"", "1.0", -1},
	}
	for _, c := range cases {
		if got := compareVersions(c.left, c.right); got != c.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", c.left, c.right, got, c.want)
		}
	}
}

func TestDuplicateAcrossUserHivesKeepsTheMostExposedVersion(t *testing.T) {
	// Two users each with their own per-user Chrome, at different versions. The
	// orchestrator stores one row per name-and-architecture, so reporting the
	// newer one would hide a genuinely vulnerable install on the same machine.
	packages, err := NormalizePackages([]RawPackage{
		{
			DisplayName: "Google Chrome", DisplayVersion: "125.0.6422.60",
			Architecture: ArchX64, InstallDate: "20240601",
		},
		{
			DisplayName: "Google Chrome", DisplayVersion: "120.0.6099.109",
			Architecture: ArchX64, InstallDate: "20240115",
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if len(packages) != 1 {
		t.Fatalf("got %d packages, want 1", len(packages))
	}
	if packages[0].Version != "120.0.6099.109" {
		t.Errorf("Version = %q, want the lower (more exposed) version", packages[0].Version)
	}
	// The install date must follow the version it describes.
	if packages[0].InstallDate == nil || *packages[0].InstallDate != "2024-01-15" {
		t.Errorf("InstallDate = %v, want the date of the retained version", packages[0].InstallDate)
	}
}

func TestDuplicateKeepsTheFirstWhenTheSecondIsNewer(t *testing.T) {
	packages, err := NormalizePackages([]RawPackage{
		{DisplayName: "7-Zip", DisplayVersion: "23.01", Architecture: ArchX64},
		{DisplayName: "7-Zip", DisplayVersion: "24.09", Architecture: ArchX64},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(packages) != 1 || packages[0].Version != "23.01" {
		t.Errorf("got %+v, want a single entry at 23.01", packages)
	}
}

// fakePE builds a minimal PE image carrying a given machine type.
func fakePE(machine uint16, peOffset uint32) []byte {
	size := int(peOffset) + 8
	if size < 64 {
		size = 64
	}
	buf := make([]byte, size)
	buf[0], buf[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(buf[0x3c:0x40], peOffset)
	copy(buf[peOffset:], []byte{'P', 'E', 0, 0})
	binary.LittleEndian.PutUint16(buf[peOffset+4:], machine)
	return buf
}

func TestPEMachineIdentifiesRealArchitecture(t *testing.T) {
	cases := map[uint16]string{
		peMachineAMD64: ArchX64,
		peMachineI386:  ArchX86,
		peMachineARM64: ArchARM64,
	}
	for machine, want := range cases {
		got, err := peMachineFromReader(bytes.NewReader(fakePE(machine, 0x80)))
		if err != nil {
			t.Fatalf("machine %#x: %v", machine, err)
		}
		if arch := ArchitectureFromPEMachine(got); arch != want {
			t.Errorf("machine %#x -> %q, want %q", machine, arch, want)
		}
	}
	// An unrecognized machine yields no opinion, so the caller keeps its fallback.
	if arch := ArchitectureFromPEMachine(0x1234); arch != "" {
		t.Errorf("unknown machine returned %q, want empty", arch)
	}
}

func TestPEMachineRejectsMalformedImages(t *testing.T) {
	bad := map[string][]byte{
		"empty":            {},
		"truncated":        {'M', 'Z'},
		"not a PE":         make([]byte, 64),
		"bad signature":    append(fakePE(peMachineAMD64, 0x80)[:0x80], 'X', 'X', 0, 0, 0, 0),
		"offset past file": fakePE(peMachineAMD64, 0x40)[:0x40],
	}
	for name, raw := range bad {
		if _, err := peMachineFromReader(bytes.NewReader(raw)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	// An absurd header offset must be refused rather than chased.
	huge := make([]byte, 64)
	huge[0], huge[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(huge[0x3c:0x40], 0x7fffffff)
	if _, err := peMachineFromReader(bytes.NewReader(huge)); err == nil {
		t.Error("out-of-range PE offset should be refused")
	}
}

func TestParseExecutableReferenceHandlesRealRegistryValues(t *testing.T) {
	// The first two are verbatim from a real Windows 11 LTSC host.
	cases := map[string]string{
		`C:\Program Files\Google\Chrome\Application\chrome.exe,0`:                                                                                      `C:\Program Files\Google\Chrome\Application\chrome.exe`,
		`"C:\Program Files\Google\Chrome\Application\151.0.7922.76\Installer\setup.exe" --uninstall --channel=stable --system-level --verbose-logging`: `C:\Program Files\Google\Chrome\Application\151.0.7922.76\Installer\setup.exe`,
		`C:\Program Files\App\app.exe`: `C:\Program Files\App\app.exe`,
		`  C:\App\a.exe , 3 `:          `C:\App\a.exe`,
		`"C:\App\a.exe"`:               `C:\App\a.exe`,
		// Not executables: discarded rather than guessed at.
		`C:\Windows\System32\shell32.dll,42`: "",
		`C:\App\icon.ico`:                    "",
		"":                                   "",
		`MsiExec.exe /X{GUID}`:               "",
	}
	for raw, want := range cases {
		if got := ParseExecutableReference(raw); got != want {
			t.Errorf("ParseExecutableReference(%q)\n  = %q\n want %q", raw, got, want)
		}
	}
}

// End-to-end over the real shape: a DisplayIcon-style reference to an x64 binary
// must resolve to x64, which is what the registry view got wrong.
func TestIconReferenceToAnX64BinaryResolvesToX64(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "chrome.exe")
	if err := os.WriteFile(exe, fakePE(peMachineAMD64, 0x80), 0o600); err != nil {
		t.Fatal(err)
	}

	resolved := ParseExecutableReference(exe + ",0")
	if resolved != exe {
		t.Fatalf("path = %q, want %q", resolved, exe)
	}
	file, err := os.Open(resolved)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	machine, err := peMachineFromReader(file)
	if err != nil {
		t.Fatal(err)
	}
	if arch := ArchitectureFromPEMachine(machine); arch != ArchX64 {
		t.Errorf("architecture = %q, want %q", arch, ArchX64)
	}
}

func TestDriversAreReportedAsDriversNotApplications(t *testing.T) {
	packages, err := NormalizePackages([]RawPackage{
		{
			DisplayName: "NVIDIA Display Driver", DisplayVersion: "31.0.15.3623",
			Publisher: "NVIDIA Corporation", Architecture: ArchX64, Kind: PackageKindDriver,
		},
		{
			DisplayName: "Google Chrome", DisplayVersion: "120.0.6099.109",
			Publisher: "Google LLC", Architecture: ArchX64,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	kinds := map[string]string{}
	for _, p := range packages {
		kinds[p.Name] = p.Kind
	}
	if kinds["NVIDIA Display Driver"] != PackageKindDriver {
		t.Errorf("driver kind = %q", kinds["NVIDIA Display Driver"])
	}
	// An entry that reports no kind is an application, which is what every
	// collector predating drivers could see.
	if kinds["Google Chrome"] != PackageKindApplication {
		t.Errorf("application kind = %q", kinds["Google Chrome"])
	}
}

func TestADriverAndAnApplicationOfTheSameNameStaySeparate(t *testing.T) {
	// Some vendors ship a control panel and a driver under one product name.
	// Collapsing them would hide whichever was seen second.
	packages, err := NormalizePackages([]RawPackage{
		{DisplayName: "Realtek Audio", DisplayVersion: "1.0", Architecture: ArchX64},
		{
			DisplayName: "Realtek Audio", DisplayVersion: "6.0.9556.1",
			Architecture: ArchX64, Kind: PackageKindDriver,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(packages) != 2 {
		t.Fatalf("got %d entries, want the driver and the application kept apart", len(packages))
	}
}
