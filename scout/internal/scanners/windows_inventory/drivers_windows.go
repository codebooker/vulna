//go:build windows

package windows_inventory

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Kernel and file-system drivers, per the Type value of a service registry key.
const (
	serviceKernelDriver     = 1
	serviceFileSystemDriver = 2
)

const servicesPath = `SYSTEM\CurrentControlSet\Services`

// readDrivers reports the kernel-mode drivers installed on this host.
//
// Drivers are a CVE class of their own — a signed but vulnerable driver is a
// standard route to kernel-mode code, and it is invisible to a software inventory
// because a driver has no uninstall entry. They are enumerated from the service
// registry, which is where Windows itself records them.
//
// Versions come from the binary's VERSIONINFO resource rather than the registry,
// because the registry records no driver version at all. That resource is also
// where the publisher lives, which is what makes a driver correlatable to a CPE
// vendor at all.
func readDrivers(ctx context.Context) ([]RawPackage, []error) {
	root, err := registry.OpenKey(
		registry.LOCAL_MACHINE, servicesPath, registry.ENUMERATE_SUB_KEYS,
	)
	if err != nil {
		return nil, []error{fmt.Errorf("open %s: %w", servicesPath, err)}
	}
	defer root.Close()

	names, err := root.ReadSubKeyNames(-1)
	if err != nil {
		return nil, []error{fmt.Errorf("enumerate %s: %w", servicesPath, err)}
	}

	drivers := make([]RawPackage, 0, 64)
	seen := make(map[string]struct{}, len(names))
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return drivers, []error{err}
		}
		entry, err := registry.OpenKey(root, name, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		driver, ok := driverFromService(entry, name)
		entry.Close()
		if !ok {
			continue
		}
		// One binary can back several service entries; report the file once.
		key := strings.ToLower(driver.DisplayName + "\x00" + driver.DisplayVersion)
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}
		drivers = append(drivers, driver)
	}
	return drivers, nil
}

func driverFromService(entry registry.Key, serviceName string) (RawPackage, bool) {
	serviceType, _, err := entry.GetIntegerValue("Type")
	if err != nil {
		return RawPackage{}, false
	}
	if serviceType != serviceKernelDriver && serviceType != serviceFileSystemDriver {
		return RawPackage{}, false
	}
	path := driverImagePath(entry, serviceName)
	if path == "" {
		return RawPackage{}, false
	}
	info, err := readVersionInfo(path)
	if err != nil || info.FileVersion == "" {
		// Without a version there is nothing to correlate against, and a driver
		// reported with no version would be an asset row that can never become a
		// finding.
		return RawPackage{}, false
	}
	name := info.ProductName
	if name == "" {
		name = info.FileDescription
	}
	if name == "" {
		name = filepath.Base(path)
	}
	return RawPackage{
		DisplayName:    name,
		DisplayVersion: info.FileVersion,
		Publisher:      info.CompanyName,
		Architecture:   driverArchitecture(path),
		Kind:           PackageKindDriver,
	}, true
}

// driverImagePath resolves where a driver's binary lives.
//
// ImagePath is frequently absent, and when present may be relative to the system
// root, prefixed with the NT object namespace, or hold an unexpanded environment
// variable. A missing entry falls back to the conventional drivers directory,
// which is where the overwhelming majority actually sit.
func driverImagePath(entry registry.Key, serviceName string) string {
	raw := stringValue(entry, "ImagePath")
	if expanded, err := registry.ExpandString(raw); err == nil && expanded != "" {
		raw = expanded
	}
	raw = strings.TrimSpace(strings.Trim(raw, `"`))
	systemRoot := os.Getenv("SystemRoot")
	if systemRoot == "" {
		systemRoot = `C:\Windows`
	}
	if raw == "" {
		return filepath.Join(systemRoot, "System32", "drivers", serviceName+".sys")
	}
	// "\??\C:\path" and "\SystemRoot\System32\..." are both common.
	raw = strings.TrimPrefix(raw, `\??\`)
	if strings.HasPrefix(strings.ToLower(raw), `\systemroot\`) {
		raw = filepath.Join(systemRoot, raw[len(`\systemroot\`):])
	} else if strings.HasPrefix(raw, `\`) {
		raw = filepath.Join(systemRoot, raw)
	} else if !filepath.IsAbs(raw) {
		raw = filepath.Join(systemRoot, raw)
	}
	if info, err := os.Stat(raw); err != nil || info.IsDir() {
		return ""
	}
	return raw
}

func driverArchitecture(path string) string {
	file, err := os.Open(path)
	if err != nil {
		return ArchUnknown
	}
	defer file.Close()
	machine, err := peMachineFromReader(file)
	if err != nil {
		return ArchUnknown
	}
	if arch := ArchitectureFromPEMachine(machine); arch != "" {
		return arch
	}
	return ArchUnknown
}

// versionInfo is the subset of a binary's VERSIONINFO resource worth reporting.
type versionInfo struct {
	FileVersion     string
	ProductName     string
	CompanyName     string
	FileDescription string
}

// readVersionInfo reads a binary's VERSIONINFO resource.
//
// This uses the documented Win32 version API rather than parsing the PE resource
// directory by hand: the layout is fiddly and the API is already bound in
// x/sys/windows, so there is no new dependency and no CGO.
func readVersionInfo(path string) (versionInfo, error) {
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil || size == 0 {
		return versionInfo{}, fmt.Errorf("no version resource in %s", path)
	}
	buffer := make([]byte, size)
	if err := windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&buffer[0])); err != nil {
		return versionInfo{}, err
	}

	// The string table is keyed by the binary's own language and codepage, so it
	// has to be read rather than assumed; en-US is not universal.
	langCodepage, err := versionTranslation(buffer)
	if err != nil {
		return versionInfo{}, err
	}
	read := func(field string) string {
		value, err := versionString(buffer, langCodepage, field)
		if err != nil {
			return ""
		}
		return value
	}
	return versionInfo{
		FileVersion:     read("FileVersion"),
		ProductName:     read("ProductName"),
		CompanyName:     read("CompanyName"),
		FileDescription: read("FileDescription"),
	}, nil
}

func versionTranslation(buffer []byte) (string, error) {
	var block unsafe.Pointer
	var length uint32
	err := windows.VerQueryValue(
		unsafe.Pointer(&buffer[0]),
		`\VarFileInfo\Translation`,
		unsafe.Pointer(&block),
		&length,
	)
	if err != nil || length < 4 {
		return "", fmt.Errorf("no translation table")
	}
	// Two 16-bit values: language id then codepage.
	pair := (*[2]uint16)(block)
	return fmt.Sprintf("%04x%04x", pair[0], pair[1]), nil
}

func versionString(buffer []byte, langCodepage, field string) (string, error) {
	var value unsafe.Pointer
	var length uint32
	sub := `\StringFileInfo\` + langCodepage + `\` + field
	if err := windows.VerQueryValue(
		unsafe.Pointer(&buffer[0]), sub, unsafe.Pointer(&value), &length,
	); err != nil || length == 0 {
		return "", fmt.Errorf("field %s absent", field)
	}
	return windows.UTF16PtrToString((*uint16)(value)), nil
}
