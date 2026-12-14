//go:build windows

package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const errorAlreadyExists = 183

var (
	kernel32DLL      = syscall.NewLazyDLL("kernel32.dll")
	procCreateMutexW = kernel32DLL.NewProc("CreateMutexW")
	procCloseHandle  = kernel32DLL.NewProc("CloseHandle")
)

// AcquireSingleInstanceMutex ensures only one bridge daemon runs at a time per user session,
// preventing two instances from fighting over the phone connection and local USB/IP port.
func AcquireSingleInstanceMutex() (func(), bool, error) {
	name, err := syscall.UTF16PtrFromString(`Local\ykDroidUsbBridgeSingleton`)
	if err != nil {
		return nil, false, err
	}
	h, _, callErr := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(name)))
	if h == 0 {
		return nil, false, fmt.Errorf("CreateMutexW failed: %w", callErr)
	}
	if errno, ok := callErr.(syscall.Errno); ok && errno == errorAlreadyExists {
		procCloseHandle.Call(h)
		return nil, false, nil
	}
	release := func() {
		procCloseHandle.Call(h)
	}
	return release, true, nil
}

func startupShortcutPath() (string, error) {
	appData := os.Getenv("APPDATA")
	if appData == "" {
		return "", fmt.Errorf("APPDATA environment variable not set")
	}
	return filepath.Join(appData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup", "ykdroid-usb-bridge.vbs"), nil
}

func installedExePath() (string, error) {
	localAppData := os.Getenv("LOCALAPPDATA")
	if localAppData == "" {
		return "", fmt.Errorf("LOCALAPPDATA environment variable not set")
	}
	return filepath.Join(localAppData, "ykdroid-usb-bridge", "ykdroid-usb-bridge.exe"), nil
}

// InstallWindowsStartup copies the current executable into %LOCALAPPDATA%\ykdroid-usb-bridge\
// (so deleting the original copy from Downloads won't break auto-start) and creates a hidden
// Startup launcher that starts automatically at every Windows login.
func InstallWindowsStartup() (string, string, error) {
	srcExe, err := os.Executable()
	if err != nil {
		return "", "", err
	}
	srcExe, _ = filepath.Abs(srcExe)

	targetExe, err := installedExePath()
	if err != nil {
		targetExe = srcExe
	} else if !strings.EqualFold(srcExe, targetExe) {
		if err := os.MkdirAll(filepath.Dir(targetExe), 0700); err != nil {
			return "", "", err
		}
		if err := copyFile(srcExe, targetExe); err != nil {
			// Fall back to launching from current path if target is locked/running
			targetExe = srcExe
		}
	}

	logPath := filepath.Join(filepath.Dir(DefaultConfigPath()), "bridge.log")
	if err := os.MkdirAll(filepath.Dir(logPath), 0700); err != nil {
		return "", "", err
	}
	vbsPath, err := startupShortcutPath()
	if err != nil {
		return "", "", err
	}
	esc := func(s string) string { return strings.ReplaceAll(s, `"`, `""`) }
	cmd := fmt.Sprintf(`"""%s"" --log ""%s"""`, esc(targetExe), esc(logPath))
	script := fmt.Sprintf("Set WshShell = CreateObject(\"WScript.Shell\")\r\nWshShell.Run %s, 0, False\r\n", cmd)
	if err := os.WriteFile(vbsPath, []byte(script), 0644); err != nil {
		return "", "", err
	}
	return targetExe, vbsPath, nil
}

func UninstallWindowsStartup() (string, error) {
	vbsPath, err := startupShortcutPath()
	if err != nil {
		return "", err
	}
	if err := os.Remove(vbsPath); err != nil && !os.IsNotExist(err) {
		return "", err
	}
	return vbsPath, nil
}

func InstallUsbipDriverViaWinget() error {
	winget, err := exec.LookPath("winget.exe")
	if err != nil {
		return fmt.Errorf("winget.exe not found; download Microsoft-signed usbip-win2 x64 from https://github.com/vadimgrn/usbip-win2/releases")
	}
	cmd := exec.Command(winget, "install", "--id", "vadimgrn.usbip-win2", "-e",
		"--accept-source-agreements", "--accept-package-agreements")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	return cmd.Run()
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}
