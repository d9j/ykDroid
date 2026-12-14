# ykDroid Windows Wireless USB Bridge

Single-file portable Windows x64 executable (`ykdroid-usb-bridge.exe`) that connects to **ykDroid** on Android over **Wi-Fi** or **Bluetooth** (auto-discovered, encrypted with P-256 ECDH + AES-256-GCM) and attaches a virtual **Yubico YubiKey 5 (`1050:0403` — FIDO2 + OTP/HMAC-SHA1)** to Windows via Microsoft-signed `usbip-win2`.

## Deploy on Any Windows 10/11 x64 Machine

1. Copy `dist\ykdroid-usb-bridge.exe` to the target PC (no Go runtime or extra DLLs needed).
2. On your Android phone, open **ykDroid → Emulate YubiKey → Wireless USB → Start wireless USB**.
3. Run `ykdroid-usb-bridge.exe`:
   - If the `usbip-win2` driver isn't installed yet on that PC, it offers to install `vadimgrn.usbip-win2` automatically via `winget`.
   - It automatically discovers your phone over **Wi-Fi** or **Bluetooth** (no IP or port needed).
   - On first run only, enter the **6-digit pairing code** shown in ykDroid once. A 256-bit persistent key is saved to `%APPDATA%\ykdroid-usb-bridge\paired.json`.
4. *(Optional)* Make it start automatically in the background at every Windows login:
   ```powershell
   .\ykdroid-usb-bridge.exe --install-startup
   ```
   This copies the executable to `%LOCALAPPDATA%\ykdroid-usb-bridge\ykdroid-usb-bridge.exe` and installs a silent Startup launcher (`--uninstall-startup` removes it).

## Useful Flags
- `--discover`: Scan Wi-Fi and list paired Bluetooth devices
- `--bluetooth`: Prefer Bluetooth Classic RFCOMM (works with zero Wi-Fi)
- `--pair`: Pair a new phone with a one-time 6-digit code
- `--forget`: Clear saved pairing credentials
- `--install-driver`: Install Microsoft-signed `usbip-win2` via `winget`
- `--install-startup` / `--uninstall-startup`: Toggle silent Windows login auto-start
- `--verbose`: Log USB/IP & CTAPHID command metadata (never logs secrets)

## Building
```powershell
.\build.ps1
```
Output: `windows-usb-bridge\dist\ykdroid-usb-bridge.exe`
