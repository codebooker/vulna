//go:build windows

package windows_inventory

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// The machine-wide uninstall keys Windows itself enumerates for Add/Remove
// Programs. The 32-bit view is a separate key rather than a redirect, so both
// must be read.
var machineUninstallSources = []struct {
	path         string
	architecture string
}{
	{`SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, ArchX64},
	{`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`, ArchX86},
}

// The same two views, relative to a user hive under HKEY_USERS.
var userUninstallSources = []struct {
	suffix       string
	architecture string
}{
	{`\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, ArchX64},
	{`\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`, ArchX86},
}

const currentVersionPath = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`

// windowsCollector reads inventory directly from the registry.
//
// Nothing here launches a process. The WinRM path has to run PowerShell because
// it is driving a remote shell; locally that would mean spawning an interpreter as
// SYSTEM on every collection, which is a larger attack surface than opening a
// read-only registry key.
type windowsCollector struct{}

func newPlatformCollector() Collector { return &windowsCollector{} }

func (c *windowsCollector) Collect(ctx context.Context) (RawOS, []RawPackage, error) {
	osInfo, err := readOS()
	if err != nil {
		return RawOS{}, nil, err
	}
	packages, err := readPackages(ctx)
	if err != nil {
		return RawOS{}, nil, err
	}
	return osInfo, packages, nil
}

func readOS() (RawOS, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, currentVersionPath, registry.QUERY_VALUE)
	if err != nil {
		return RawOS{}, fmt.Errorf("open %s: %w", currentVersionPath, err)
	}
	defer key.Close()

	info := RawOS{
		ProductName:    stringValue(key, "ProductName"),
		DisplayVersion: stringValue(key, "DisplayVersion"),
		CurrentBuild:   stringValue(key, "CurrentBuild"),
	}
	// The major/minor pair and the UBR are DWORDs, unlike the build which is a
	// string. Windows has been inconsistent about this for years.
	info.MajorVersion = integerValue(key, "CurrentMajorVersionNumber")
	info.MinorVersion = integerValue(key, "CurrentMinorVersionNumber")
	info.UBR = integerValue(key, "UBR")
	return info, nil
}

func readPackages(ctx context.Context) ([]RawPackage, error) {
	var packages []RawPackage
	var failures []error

	for _, source := range machineUninstallSources {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		found, err := readUninstallKey(ctx, registry.LOCAL_MACHINE, source.path, source.architecture)
		if err != nil {
			// A missing view is normal — WOW6432Node does not exist on a 32-bit
			// install. Record it and keep going: a partial inventory from the
			// views that do exist is worth more than no inventory.
			failures = append(failures, fmt.Errorf("%s: %w", source.path, err))
			continue
		}
		packages = append(packages, found...)
	}

	userPackages, userFailures := readUserPackages(ctx)
	packages = append(packages, userPackages...)
	failures = append(failures, userFailures...)

	// Drivers have no uninstall entry, so a software inventory alone never sees
	// them — and a signed-but-vulnerable driver is a route to kernel mode.
	drivers, driverFailures := readDrivers(ctx)
	packages = append(packages, drivers...)
	failures = append(failures, driverFailures...)

	// Only fail when nothing at all could be read, which means the registry is
	// genuinely unavailable rather than a view simply being absent.
	if len(packages) == 0 && len(failures) > 0 {
		return nil, fmt.Errorf("no software inventory could be read: %w", errors.Join(failures...))
	}
	return packages, nil
}

// readUserPackages collects per-user installs from every loaded user hive.
//
// This deliberately does not read HKEY_CURRENT_USER. The agent runs as
// LocalSystem, so HKCU is SYSTEM's own profile — which has no installed software
// — and reading it would silently miss every per-user install while appearing to
// cover them. Per-user installs are not an edge case: Chrome installs that way by
// default.
//
// HKEY_USERS exposes each *loaded* hive by SID, which covers logged-on users and
// any service account with a live profile. A user who has never signed in since
// boot has an unloaded hive and is not visible here; mounting NTUSER.DAT to reach
// them would mean writing to other users' profiles, which a read-only collector
// should not do.
func readUserPackages(ctx context.Context) ([]RawPackage, []error) {
	var packages []RawPackage
	var failures []error

	users, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil, []error{fmt.Errorf("open HKEY_USERS: %w", err)}
	}
	defer users.Close()

	sids, err := users.ReadSubKeyNames(-1)
	if err != nil {
		return nil, []error{fmt.Errorf("enumerate HKEY_USERS: %w", err)}
	}
	for _, sid := range sids {
		if err := ctx.Err(); err != nil {
			return packages, failures
		}
		if skipUserHive(sid) {
			continue
		}
		for _, source := range userUninstallSources {
			found, err := readUninstallKey(
				ctx, registry.USERS, sid+source.suffix, source.architecture,
			)
			if err != nil {
				// Most users have neither view; absence is the norm, not a fault.
				continue
			}
			packages = append(packages, found...)
		}
	}
	return packages, failures
}

// skipUserHive filters the HKEY_USERS entries that are not real user profiles.
//
// ".DEFAULT" is the template for new profiles, the "_Classes" hives are COM
// registration rather than installed software, and the three well-known service
// SIDs own no user-installed applications.
func skipUserHive(sid string) bool {
	if strings.HasSuffix(sid, "_Classes") || strings.EqualFold(sid, ".DEFAULT") {
		return true
	}
	switch sid {
	case "S-1-5-18", "S-1-5-19", "S-1-5-20": // LocalSystem, LocalService, NetworkService
		return true
	}
	return false
}

func readUninstallKey(
	ctx context.Context, hive registry.Key, path, architecture string,
) ([]RawPackage, error) {
	root, err := registry.OpenKey(hive, path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	names, err := root.ReadSubKeyNames(-1)
	if err != nil {
		return nil, err
	}
	packages := make([]RawPackage, 0, len(names))
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entry, err := registry.OpenKey(root, name, registry.QUERY_VALUE)
		if err != nil {
			// An entry being removed mid-enumeration is ordinary, not an error
			// worth abandoning the whole view for.
			continue
		}
		packages = append(packages, RawPackage{
			DisplayName:    stringValue(entry, "DisplayName"),
			DisplayVersion: stringValue(entry, "DisplayVersion"),
			Publisher:      stringValue(entry, "Publisher"),
			InstallDate:    stringValue(entry, "InstallDate"),
			// Prefer the binary's own machine type; the registry view is only a
			// fallback because it describes where the entry lives, not what the
			// application is.
			Architecture: resolveArchitecture(entry, architecture),
			// Any nonzero value hides the entry from Add/Remove Programs, not
			// just 1.
			SystemComponent: isTrueDword(entry, "SystemComponent"),
		})
		entry.Close()
	}
	return packages, nil
}

// resolveArchitecture reports the application's real machine type where it can
// be determined, falling back to the registry view.
//
// The view is a poor proxy: 64-bit Chrome and 64-bit Edge both register under
// WOW6432Node, so a view-derived label calls the two most common applications on
// a Windows desktop 32-bit. Reading the PE header of the binary the entry points
// at is cheap and correct.
func resolveArchitecture(entry registry.Key, viewArchitecture string) string {
	path := executablePath(entry)
	if path == "" {
		return viewArchitecture
	}
	file, err := os.Open(path)
	if err != nil {
		return viewArchitecture
	}
	defer file.Close()
	machine, err := peMachineFromReader(file)
	if err != nil {
		return viewArchitecture
	}
	if resolved := ArchitectureFromPEMachine(machine); resolved != "" {
		return resolved
	}
	return viewArchitecture
}

// executablePath finds a binary to inspect for an uninstall entry.
//
// DisplayIcon usually points straight at the application's main executable;
// UninstallString is the fallback, though it often names an installer stub rather
// than the application. Both may be REG_EXPAND_SZ containing %ProgramFiles% and
// both may carry quotes, arguments, or an icon index, so each candidate is
// expanded and trimmed before use. Anything that is not an existing .exe is
// discarded rather than guessed at.
func executablePath(entry registry.Key) string {
	for _, value := range []string{"DisplayIcon", "UninstallString"} {
		if path := cleanExecutablePath(stringValue(entry, value)); path != "" {
			return path
		}
	}
	return ""
}

func cleanExecutablePath(raw string) string {
	// An unexpanded REG_EXPAND_SZ would fail to open and silently cost us the
	// real architecture, which is the whole point of reading the binary.
	candidate := strings.TrimSpace(raw)
	if expanded, err := registry.ExpandString(candidate); err == nil && expanded != "" {
		candidate = expanded
	}
	// The shape parsing is portable and unit-tested; only the filesystem check
	// belongs here.
	candidate = ParseExecutableReference(candidate)
	if candidate == "" {
		return ""
	}
	if info, err := os.Stat(candidate); err != nil || info.IsDir() {
		return ""
	}
	return candidate
}

// isTrueDword reports whether a DWORD flag is set to any nonzero value.
func isTrueDword(key registry.Key, name string) bool {
	value, _, err := key.GetIntegerValue(name)
	return err == nil && value != 0
}

// stringValue reads a string value, treating any absent or wrong-typed value as
// empty. Normalization decides what a missing field means.
func stringValue(key registry.Key, name string) string {
	value, _, err := key.GetStringValue(name)
	if err != nil {
		return ""
	}
	return value
}

// integerValue reads a DWORD/QWORD as its decimal string, or "" when absent.
func integerValue(key registry.Key, name string) string {
	value, _, err := key.GetIntegerValue(name)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d", value)
}
