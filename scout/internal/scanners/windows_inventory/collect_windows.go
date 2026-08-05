//go:build windows

package windows_inventory

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/sys/windows/registry"
)

// The uninstall keys Windows itself enumerates for Add/Remove Programs. The
// 32-bit view is a separate key rather than a redirect, so both must be read; the
// per-user hive is the one a remote credentialed read cannot see at all, because
// it is only mounted for an interactively logged-on user.
var uninstallSources = []struct {
	hive         registry.Key
	path         string
	architecture string
}{
	{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, ArchX64},
	{
		registry.LOCAL_MACHINE,
		`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`,
		ArchX86,
	},
	{registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, ArchX64},
	{
		registry.CURRENT_USER,
		`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`,
		ArchX86,
	},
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
	for _, source := range uninstallSources {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		found, err := readUninstallKey(ctx, source.hive, source.path, source.architecture)
		if err != nil {
			// A missing hive or view is normal — WOW6432Node does not exist on a
			// 32-bit install, and HKCU is absent when running as a service with no
			// interactive user. Record it and keep going: a partial inventory from
			// the views that do exist is worth more than no inventory.
			failures = append(failures, fmt.Errorf("%s: %w", source.path, err))
			continue
		}
		packages = append(packages, found...)
	}
	// Only fail when nothing at all could be read, which means the registry is
	// genuinely unavailable rather than a view simply being absent.
	if len(packages) == 0 && len(failures) > 0 {
		return nil, fmt.Errorf("no software inventory could be read: %w", errors.Join(failures...))
	}
	return packages, nil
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
			DisplayName:     stringValue(entry, "DisplayName"),
			DisplayVersion:  stringValue(entry, "DisplayVersion"),
			Publisher:       stringValue(entry, "Publisher"),
			InstallDate:     stringValue(entry, "InstallDate"),
			Architecture:    architecture,
			SystemComponent: integerValue(entry, "SystemComponent") == "1",
		})
		entry.Close()
	}
	return packages, nil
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
