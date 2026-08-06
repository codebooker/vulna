//go:build windows

// Package traymenu shows the VulnaAgent's status in the Windows notification area.
//
// This is a separate process from the agent by necessity, not by preference. The
// agent runs as a LocalSystem service in session 0, which has no desktop: a
// service cannot draw a tray icon at all. So the companion runs in the logged-in
// user's session and reads the status file the agent publishes.
//
// It is deliberately read-only. It holds no credential, opens no socket, and
// sends the agent nothing — so a standard user running it gains no ability they
// did not already have, and there is no channel through which a user-session
// process could ask a privileged one to act.
package traymenu

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/codebooker/vulna/scout/internal/hostagent"
)

var (
	shell32 = windows.NewLazySystemDLL("shell32.dll")
	user32  = windows.NewLazySystemDLL("user32.dll")

	shellNotifyIcon  = shell32.NewProc("Shell_NotifyIconW")
	loadIcon         = user32.NewProc("LoadIconW")
	loadImage        = user32.NewProc("LoadImageW")
	createPopupMenu  = user32.NewProc("CreatePopupMenu")
	destroyMenu      = user32.NewProc("DestroyMenu")
	appendMenu       = user32.NewProc("AppendMenuW")
	trackPopupMenu   = user32.NewProc("TrackPopupMenu")
	getCursorPos     = user32.NewProc("GetCursorPos")
	setForegroundWin = user32.NewProc("SetForegroundWindow")
	postQuitMessage  = user32.NewProc("PostQuitMessage")
	defWindowProc    = user32.NewProc("DefWindowProcW")
	registerClassEx  = user32.NewProc("RegisterClassExW")
	createWindowEx   = user32.NewProc("CreateWindowExW")
	destroyWindow    = user32.NewProc("DestroyWindow")
	getMessage       = user32.NewProc("GetMessageW")
	translateMessage = user32.NewProc("TranslateMessage")
	dispatchMessage  = user32.NewProc("DispatchMessageW")
	setTimer         = user32.NewProc("SetTimer")
)

const (
	nimAdd         = 0x00000000
	nimModify      = 0x00000001
	nimDelete      = 0x00000002
	nifMessage     = 0x00000001
	nifIcon        = 0x00000002
	nifTip         = 0x00000004
	wmDestroy      = 0x0002
	wmCommand      = 0x0111
	wmTimer        = 0x0113
	wmRButtonUp    = 0x0205
	wmLButtonUp    = 0x0202
	wmTrayCallback = 0x0400 + 1 // WM_APP + 1
	mfString       = 0x00000000
	mfSeparator    = 0x00000800
	mfGrayed       = 0x00000001
	tpmRightButton = 0x0002
	idiApplication = 32512
	imageIcon      = 1
	lrLoadFromFile = 0x00000010
	lrDefaultSize  = 0x00000040
	lrShared       = 0x00008000
	// The icon file ships beside the executable rather than being compiled in,
	// which keeps the build free of a resource-compiler step.
	iconFileName     = "vulna.ico"
	refreshTimerID   = 1
	refreshEveryMSec = 5000
)

// Menu command identifiers. Only Exit acts; everything else is informational,
// which is the whole point of a status-only tray.
const (
	cmdExit = 1000
)

type notifyIconData struct {
	CbSize           uint32
	HWnd             windows.Handle
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            windows.Handle
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         windows.GUID
	HBalloonIcon     windows.Handle
}

type point struct{ X, Y int32 }

type msg struct {
	HWnd    windows.Handle
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}

type wndClassEx struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     windows.Handle
	HIcon         windows.Handle
	HCursor       windows.Handle
	HbrBackground windows.Handle
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       windows.Handle
}

// Tray owns the notification-area icon and its menu.
type Tray struct {
	stateDir string
	hwnd     windows.Handle
	icon     notifyIconData
	status   hostagent.Status
	loadErr  error
}

// Run shows the icon and services its message loop until the user exits.
func Run(stateDir string) error {
	tray := &Tray{stateDir: stateDir}
	if err := tray.createWindow(); err != nil {
		return err
	}
	defer destroyWindow.Call(uintptr(tray.hwnd))

	tray.refresh()
	if err := tray.addIcon(); err != nil {
		return err
	}
	defer tray.removeIcon()

	// Poll rather than watch: the status file is written by another process in
	// another session, and a few seconds of staleness is irrelevant for a display
	// that answers "is it working".
	setTimer.Call(uintptr(tray.hwnd), refreshTimerID, refreshEveryMSec, 0)
	tray.pump()
	return nil
}

func (t *Tray) createWindow() error {
	var instance windows.Handle
	if err := windows.GetModuleHandleEx(0, nil, &instance); err != nil {
		return fmt.Errorf("module handle: %w", err)
	}
	className, err := windows.UTF16PtrFromString("VulnaAgentTray")
	if err != nil {
		return err
	}
	class := wndClassEx{
		Style:         0,
		LpfnWndProc:   syscall.NewCallback(t.wndProc),
		HInstance:     instance,
		LpszClassName: className,
	}
	class.CbSize = uint32(unsafe.Sizeof(class))
	if ret, _, err := registerClassEx.Call(uintptr(unsafe.Pointer(&class))); ret == 0 {
		return fmt.Errorf("register window class: %w", err)
	}
	// A message-only window: it is never shown, it exists solely to receive the
	// icon's callbacks.
	hwnd, _, err := createWindowEx.Call(
		0, uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(className)),
		0, 0, 0, 0, 0, 0, 0, uintptr(instance), 0,
	)
	if hwnd == 0 {
		return fmt.Errorf("create window: %w", err)
	}
	t.hwnd = windows.Handle(hwnd)
	return nil
}

// brandIcon loads the Vulna mark from beside the executable.
//
// Falls back to the stock application icon rather than failing: an installation
// missing its icon file should still show that the agent is running, which is the
// point of the tray. Loaded at the shell's preferred size so the multi-resolution
// file supplies the right one for the current DPI.
func brandIcon() windows.Handle {
	executable, err := os.Executable()
	if err == nil {
		path, err := windows.UTF16PtrFromString(
			filepath.Join(filepath.Dir(executable), iconFileName),
		)
		if err == nil {
			handle, _, _ := loadImage.Call(
				0, uintptr(unsafe.Pointer(path)), imageIcon, 0, 0,
				lrLoadFromFile|lrDefaultSize|lrShared,
			)
			if handle != 0 {
				return windows.Handle(handle)
			}
		}
	}
	stock, _, _ := loadIcon.Call(0, uintptr(idiApplication))
	return windows.Handle(stock)
}

func (t *Tray) addIcon() error {
	icon := brandIcon()
	t.icon = notifyIconData{
		HWnd:             t.hwnd,
		UID:              1,
		UFlags:           nifMessage | nifIcon | nifTip,
		UCallbackMessage: wmTrayCallback,
		HIcon:            icon,
	}
	t.icon.CbSize = uint32(unsafe.Sizeof(t.icon))
	t.setTip()
	if ret, _, err := shellNotifyIcon.Call(nimAdd, uintptr(unsafe.Pointer(&t.icon))); ret == 0 {
		return fmt.Errorf("add tray icon: %w", err)
	}
	return nil
}

func (t *Tray) removeIcon() {
	shellNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&t.icon)))
}

func (t *Tray) setTip() {
	tip := t.view().Tooltip()
	encoded, err := windows.UTF16FromString(tip)
	if err != nil {
		return
	}
	// The tooltip is a fixed-size buffer; a longer string is truncated rather
	// than overrunning it.
	copy(t.icon.SzTip[:len(t.icon.SzTip)-1], encoded)
}

func (t *Tray) refresh() {
	status, err := hostagent.ReadStatus(t.stateDir)
	t.status, t.loadErr = status, err
	t.setTip()
	shellNotifyIcon.Call(nimModify, uintptr(unsafe.Pointer(&t.icon)))
}

func (t *Tray) view() View { return View{Status: t.status, Err: t.loadErr} }

func (t *Tray) showMenu() {
	menu, _, _ := createPopupMenu.Call()
	if menu == 0 {
		return
	}
	defer destroyMenu.Call(menu)

	for _, line := range t.view().MenuLines() {
		text, err := windows.UTF16PtrFromString(line)
		if err != nil {
			continue
		}
		// Greyed: these are facts, not actions. Nothing here commands the agent.
		appendMenu.Call(menu, mfString|mfGrayed, 0, uintptr(unsafe.Pointer(text)))
	}
	appendMenu.Call(menu, mfSeparator, 0, 0)
	exitText, _ := windows.UTF16PtrFromString("Hide tray icon")
	appendMenu.Call(menu, mfString, cmdExit, uintptr(unsafe.Pointer(exitText)))

	var cursor point
	getCursorPos.Call(uintptr(unsafe.Pointer(&cursor)))
	// Required by the shell, or the menu will not dismiss when focus is lost.
	setForegroundWin.Call(uintptr(t.hwnd))
	trackPopupMenu.Call(
		menu, tpmRightButton, uintptr(cursor.X), uintptr(cursor.Y), 0, uintptr(t.hwnd), 0,
	)
}

func (t *Tray) wndProc(hwnd windows.Handle, message uint32, wparam, lparam uintptr) uintptr {
	switch message {
	case wmTrayCallback:
		if lparam == wmRButtonUp || lparam == wmLButtonUp {
			t.refresh()
			t.showMenu()
		}
	case wmTimer:
		t.refresh()
	case wmCommand:
		if wparam&0xffff == cmdExit {
			postQuitMessage.Call(0)
		}
	case wmDestroy:
		postQuitMessage.Call(0)
	}
	ret, _, _ := defWindowProc.Call(uintptr(hwnd), uintptr(message), wparam, lparam)
	return ret
}

func (t *Tray) pump() {
	var message msg
	for {
		ret, _, _ := getMessage.Call(uintptr(unsafe.Pointer(&message)), 0, 0, 0)
		if int32(ret) <= 0 {
			return
		}
		translateMessage.Call(uintptr(unsafe.Pointer(&message)))
		dispatchMessage.Call(uintptr(unsafe.Pointer(&message)))
	}
}
