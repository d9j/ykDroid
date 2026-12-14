//go:build windows

package main

import (
	"bufio"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type bridgeOptions struct {
	wifiAddr   string
	preferBT   bool
	btName     string
	btAddr     string
	code       string
	forcePair  bool
	localPort  int
	noAttach   bool
	once       bool
	verbose    bool
	usbipPath  string
	configPath string
}

type dialResult struct {
	conn      io.ReadWriteCloser
	desc      string
	wifiAddr  string
	btAddrStr string
}

func main() {
	wifiAddr := flag.String("wifi", "", "Optional manual Wi-Fi endpoint (default: auto-discover over Wi-Fi and Bluetooth)")
	useBT := flag.Bool("bluetooth", false, "Prefer Bluetooth Classic RFCOMM auto-discovery")
	btName := flag.String("bt-name", "", "Optional Bluetooth device name filter (e.g. 'MI 9')")
	btAddr := flag.String("bt-addr", "", "Optional Bluetooth MAC address (e.g. AA:BB:CC:DD:EE:FF)")
	listBT := flag.Bool("list-bt", false, "List paired Windows Bluetooth devices and exit")
	discoverOnly := flag.Bool("discover", false, "Scan Wi-Fi and Bluetooth for ykDroid phones and exit")
	code := flag.String("code", "", "One-time 6-digit pairing code (only needed for first-time pairing)")
	pairMode := flag.Bool("pair", false, "Pair a new phone using a one-time 6-digit code")
	forget := flag.Bool("forget", false, "Forget saved persistent pairing and exit")
	installStartup := flag.Bool("install-startup", false, "Copy to %LOCALAPPDATA% and auto-start silently when Windows starts")
	uninstallStartup := flag.Bool("uninstall-startup", false, "Remove ykdroid-usb-bridge from Windows Startup")
	installDriver := flag.Bool("install-driver", false, "Install the Microsoft-signed usbip-win2 Windows x64 driver via winget and exit")
	logFile := flag.String("log", "", "Optional log file path")
	localPort := flag.Int("port", 3240, "Local loopback TCP port for usbip-win2")
	noAttach := flag.Bool("no-attach", false, "Serve USB/IP on 127.0.0.1:<port> without auto-running usbip.exe attach")
	once := flag.Bool("once", false, "Exit after one session instead of automatically reconnecting")
	verbose := flag.Bool("verbose", false, "Log USB/IP URB and CTAPHID metadata (no credential data)")
	usbipPath := flag.String("usbip", "", "Optional full path to usbip.exe from usbip-win2")
	flag.Parse()

	if *logFile != "" {
		_ = os.MkdirAll(filepath.Dir(*logFile), 0700)
		if f, err := os.OpenFile(*logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600); err == nil {
			defer f.Close()
			log.SetOutput(f)
		}
	}

	if *installDriver {
		fmt.Println("Installing Microsoft-signed usbip-win2 virtual USB driver via winget...")
		if err := InstallUsbipDriverViaWinget(); err != nil {
			log.Fatalf("Driver installation failed: %v", err)
		}
		fmt.Println("usbip-win2 driver installed successfully.")
		return
	}

	if *installStartup {
		exe, vbs, err := InstallWindowsStartup()
		if err != nil {
			log.Fatalf("Failed to install Windows Startup entry: %v", err)
		}
		fmt.Printf("Installed standalone executable:\n  %s\n", exe)
		fmt.Printf("Installed silent Windows Startup launcher:\n  %s\n", vbs)
		return
	}
	if *uninstallStartup {
		p, err := UninstallWindowsStartup()
		if err != nil {
			log.Fatalf("Failed to remove Windows Startup entry: %v", err)
		}
		fmt.Printf("Removed Windows Startup launcher: %s\n", p)
		return
	}

	if *listBT {
		printPairedBluetooth()
		return
	}

	configPath := DefaultConfigPath()
	if *forget {
		releaseMutex, acquired, err := AcquireSingleInstanceMutex()
	if err != nil {
		log.Fatalf("Failed to acquire singleton lock: %v", err)
	}
	if !acquired {
		log.Fatal("Another ykdroid-usb-bridge instance is already running. Close the existing instance first.")
	}
	defer releaseMutex()

	cfg, err := LoadConfig(configPath)
		if err != nil {
			log.Fatalf("Failed to load config: %v", err)
		}
		cfg.ClearPairing()
		if err := SaveConfig(configPath, cfg); err != nil {
			log.Fatalf("Failed to save config: %v", err)
		}
		fmt.Printf("Cleared saved pairing in %s\n", configPath)
		return
	}

	if *discoverOnly {
		fmt.Println("Scanning Wi-Fi LAN for ykDroid...")
		devs := DiscoverWifiDevices(2 * time.Second)
		if len(devs) == 0 {
			fmt.Println("  No ykDroid devices responded on Wi-Fi.")
		} else {
			for _, d := range devs {
				fmt.Printf("  %-18s %-22s id=%s pairing=%v\n", d.Name, d.Addr(), d.DeviceIDHex[:8], d.PairingOpen)
			}
		}
		fmt.Println("Paired Bluetooth devices:")
		printPairedBluetooth()
		return
	}

	releaseMutex, acquired, err := AcquireSingleInstanceMutex()
	if err != nil {
		log.Fatalf("Failed to acquire singleton lock: %v", err)
	}
	if !acquired {
		log.Fatal("Another ykdroid-usb-bridge instance is already running. Close the existing instance first.")
	}
	defer releaseMutex()

	cfg, err := LoadConfig(configPath)
	if err != nil {
		log.Fatalf("Failed to initialize config (%s): %v", configPath, err)
	}

	opts := bridgeOptions{
		wifiAddr:   *wifiAddr,
		preferBT:   *useBT || *btName != "" || *btAddr != "",
		btName:     *btName,
		btAddr:     *btAddr,
		code:       NormalizePairingCode(*code),
		forcePair:  *pairMode || *code != "",
		localPort:  *localPort,
		noAttach:   *noAttach,
		once:       *once,
		verbose:    *verbose,
		usbipPath:  *usbipPath,
		configPath: configPath,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	usbipExe := ""
	if !opts.noAttach {
		usbipExe = findUsbipExe(opts.usbipPath)
		if usbipExe == "" && *logFile == "" {
			fmt.Println("Microsoft-signed usbip-win2 virtual USB driver was not found on this PC.")
			fmt.Print("Install it now via winget (vadimgrn.usbip-win2)? [Y/n]: ")
			ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			ans = strings.ToLower(strings.TrimSpace(ans))
			if ans == "" || ans == "y" || ans == "yes" {
				if err := InstallUsbipDriverViaWinget(); err != nil {
					log.Printf("Driver install did not complete: %v", err)
				} else {
					usbipExe = findUsbipExe(opts.usbipPath)
				}
			}
		}
		if usbipExe == "" {
			log.Printf("usbip.exe not found; install via: ykdroid-usb-bridge.exe --install-driver")
		} else {
			cleanupStaleYubiKeyPorts(usbipExe)
		}
	}

	// Bind the loopback USB/IP listener once and reuse across reconnects.
	// If port 3240 is occupied by another service (e.g. usbipd-win), fall back to an ephemeral port.
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", opts.localPort))
	if err != nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			log.Fatalf("Cannot bind local loopback USB/IP port: %v", err)
		}
		opts.localPort = ln.Addr().(*net.TCPAddr).Port
		log.Printf("Default USB/IP port busy; using loopback port %d automatically.", opts.localPort)
	}
	defer ln.Close()

	var currentProxyMu sync.Mutex
	var currentProxy *UsbIpProxy
	go func() {
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			currentProxyMu.Lock()
			p := currentProxy
			currentProxyMu.Unlock()
			if p == nil {
				_ = c.Close()
				continue
			}
			go p.HandleLocalConn(c)
		}
	}()

	for {
		stop := runSingleSession(cfg, &opts, usbipExe, sigCh, func(p *UsbIpProxy) {
			currentProxyMu.Lock()
			currentProxy = p
			currentProxyMu.Unlock()
		})
		if stop || opts.once {
			return
		}
		// Wait briefly before next auto-discovery cycle (abort immediately on Ctrl+C)
		select {
		case sig := <-sigCh:
			log.Printf("Received %v, stopping.", sig)
			return
		case <-time.After(3 * time.Second):
		}
	}
}

func runSingleSession(cfg *PairedConfig, opts *bridgeOptions, usbipExe string, sigCh <-chan os.Signal, setProxy func(*UsbIpProxy)) bool {
	clientID, err := cfg.ClientID()
	if err != nil {
		log.Fatalf("Invalid client ID: %v", err)
	}
	savedKey, hasSavedKey := cfg.PersistentKey()
	needPairing := opts.forcePair || !hasSavedKey

	if needPairing {
		log.Printf("Searching for ykDroid phone to pair (Wi-Fi + Bluetooth)...")
	} else {
		log.Printf("Auto-discovering paired phone %q over Wi-Fi / Bluetooth...", cfg.DeviceName)
	}

	dial, err := discoverAndDial(cfg, opts, needPairing)
	if err != nil {
		log.Printf("Phone not found yet (%v); retrying automatically...", err)
		return false
	}
	defer dial.conn.Close()
	log.Printf("Connected to phone over %s; authenticating encrypted tunnel...", dial.desc)

	var tunnel *WirelessTunnel
	if !needPairing {
		tunnel, err = DialTunnelWithKey(dial.conn, clientID, savedKey)
		if err != nil {
			var hsErr *HandshakeStatusError
			if errors.As(err, &hsErr) && hsErr.Status == HandshakeUnknownClient {
				log.Printf("Phone forgot this PC's pairing. Run with --pair once after tapping 'Pair another PC' in ykDroid.")
				return opts.once
			}
			log.Printf("Auto-reconnect handshake failed: %v", err)
			return false
		}
		log.Printf("Authenticated automatically with saved 256-bit key (zero PIN)!")
	} else {
		pairingCode := opts.code
		if pairingCode == "" {
			fmt.Printf("Found ykDroid over %s. Enter 6-digit pairing code shown on phone: ", dial.desc)
			reader := bufio.NewReader(os.Stdin)
			line, _ := reader.ReadString('\n')
			pairingCode = NormalizePairingCode(line)
			if pairingCode == "" {
				log.Printf("No pairing code entered.")
				return true
			}
		}
		tunnel, err = DialTunnelWithCode(dial.conn, clientID, pairingCode)
		if err != nil {
			log.Printf("Pairing handshake failed: %v", err)
			opts.code = ""
			return opts.once
		}
		// One-time code succeeded; clear one-time flags so future reconnects use saved key!
		opts.code = ""
		opts.forcePair = false
		log.Printf("Pairing handshake succeeded; waiting for persistent 256-bit key grant...")
	}
	defer tunnel.MarkClosed()

	// Send PC hostname so ykDroid displays a friendly paired PC name.
	if host, hErr := os.Hostname(); hErr == nil && host != "" {
		_ = tunnel.WriteFrame(TypeClientInfo, []byte(host))
	}

	// Update cached Wi-Fi / Bluetooth endpoint for instant future reconnects.
	changed := false
	if dial.wifiAddr != "" && cfg.LastWifiAddr != dial.wifiAddr {
		cfg.LastWifiAddr = dial.wifiAddr
		changed = true
	}
	if dial.btAddrStr != "" && cfg.LastBtAddr != dial.btAddrStr {
		cfg.LastBtAddr = dial.btAddrStr
		changed = true
	}
	if changed {
		_ = SaveConfig(opts.configPath, cfg)
	}

	proxy := NewUsbIpProxy(tunnel, opts.verbose, func(grant PairGrant) {
		cfg.DeviceIDHex = hex.EncodeToString(grant.DeviceID)
		cfg.PersistentKeyHex = hex.EncodeToString(grant.PersistentKey)
		if grant.DeviceName != "" {
			cfg.DeviceName = grant.DeviceName
		}
		wipeBytes(grant.PersistentKey)
		if err := SaveConfig(opts.configPath, cfg); err != nil {
			log.Printf("Warning: failed to save persistent pairing: %v", err)
		} else {
			log.Printf("Saved permanent pairing for %q in %s — future connections need NO IP, port, or PIN!",
				cfg.DeviceName, opts.configPath)
		}
	})
	setProxy(proxy)
	defer setProxy(nil)

	tunnelErrCh := make(chan error, 1)
	go func() {
		tunnelErrCh <- proxy.RunTunnelReader()
	}()
	go proxy.RunKeepalive()

	var attachedPort string
	if !opts.noAttach && usbipExe != "" {
		cleanupStaleYubiKeyPorts(usbipExe)
		port, attachErr := attachUsbip(usbipExe, opts.localPort)
		if attachErr != nil {
			log.Printf("Auto-attach via %s failed: %v", usbipExe, attachErr)
		} else {
			attachedPort = port
			log.Printf("Attached Yubico YubiKey OTP+FIDO (1050:0403) on Windows USB port %s.", port)
		}
	}

	stopAll := false
	select {
	case sig := <-sigCh:
		log.Printf("Received %v, detaching virtual YubiKey...", sig)
		stopAll = true
	case err := <-tunnelErrCh:
		log.Printf("Connection to phone closed (%v); detaching virtual YubiKey...", err)
	}

	if usbipExe != "" && attachedPort != "" {
		detachUsbip(usbipExe, attachedPort)
	}
	tunnel.MarkClosed()
	_ = dial.conn.Close()
	return stopAll
}

func discoverAndDial(cfg *PairedConfig, opts *bridgeOptions, needPairing bool) (*dialResult, error) {
	// 1. Explicit manual --wifi override if provided
	if opts.wifiAddr != "" {
		target := opts.wifiAddr
		if !strings.Contains(target, ":") {
			target += ":32400"
		}
		if res, err := dialTCP(target, 5*time.Second); err == nil {
			return res, nil
		} else if !opts.preferBT {
			return nil, err
		}
	}

	// 2. If user specifically requested --bluetooth / --bt-name / --bt-addr, try Bluetooth first
	if opts.preferBT {
		if res, err := dialBluetoothAuto(cfg, opts.btName, opts.btAddr); err == nil {
			return res, nil
		}
	}

	// 3. Fast path: if already paired and we have a cached Wi-Fi address, try it directly (1.5s timeout)
	if !needPairing && cfg.LastWifiAddr != "" {
		if res, err := dialTCP(cfg.LastWifiAddr, 1500*time.Millisecond); err == nil {
			return res, nil
		}
	}

	// 4. Wi-Fi LAN UDP broadcast + multicast auto-discovery
	discovered := DiscoverWifiDevices(1500 * time.Millisecond)
	if dev, ok := selectBestDiscovered(discovered, cfg.DeviceIDHex, needPairing); ok {
		log.Printf("Auto-discovered %q on Wi-Fi at %s", dev.Name, dev.Addr())
		if res, err := dialTCP(dev.Addr(), 4*time.Second); err == nil {
			return res, nil
		}
	}

	// 5. Automatic Bluetooth Classic RFCOMM discovery fallback (works with zero Wi-Fi!)
	if !opts.preferBT {
		if res, err := dialBluetoothAuto(cfg, opts.btName, opts.btAddr); err == nil {
			return res, nil
		}
	}

	return nil, errors.New("no ykDroid phone discovered on Wi-Fi or Bluetooth")
}

func selectBestDiscovered(devs []DiscoveredDevice, wantedDeviceID string, needPairing bool) (DiscoveredDevice, bool) {
	if len(devs) == 0 {
		return DiscoveredDevice{}, false
	}
	if !needPairing && wantedDeviceID != "" {
		for _, d := range devs {
			if strings.EqualFold(d.DeviceIDHex, wantedDeviceID) {
				return d, true
			}
		}
	}
	if needPairing {
		for _, d := range devs {
			if d.PairingOpen {
				return d, true
			}
		}
	}
	return devs[0], true
}

func dialTCP(target string, timeout time.Duration) (*dialResult, error) {
	conn, err := net.DialTimeout("tcp", target, timeout)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return &dialResult{
		conn:     conn,
		desc:     "Wi-Fi (" + target + ")",
		wifiAddr: target,
	}, nil
}

func dialBluetoothAuto(cfg *PairedConfig, btName string, btAddr string) (*dialResult, error) {
	if btAddr != "" {
		addr, err := ParseBluetoothAddress(btAddr)
		if err != nil {
			return nil, err
		}
		conn, err := DialBluetoothRFCOMM(addr)
		if err != nil {
			return nil, err
		}
		mac := FormatBluetoothAddress(addr)
		return &dialResult{conn: conn, desc: "Bluetooth (" + mac + ")", btAddrStr: mac}, nil
	}

	// Fast path: try previously paired phone Bluetooth MAC first
	if btName == "" && cfg.LastBtAddr != "" {
		if addr, err := ParseBluetoothAddress(cfg.LastBtAddr); err == nil {
			if conn, err := DialBluetoothRFCOMM(addr); err == nil {
				return &dialResult{
					conn:      conn,
					desc:      "Bluetooth (" + cfg.LastBtAddr + ")",
					btAddrStr: cfg.LastBtAddr,
				}, nil
			}
		}
	}

	devices, err := ListPairedBluetoothDevices()
	if err != nil || len(devices) == 0 {
		return nil, errors.New("no paired Bluetooth devices")
	}

	var phones, others []BluetoothDevice
	filter := strings.ToLower(strings.TrimSpace(btName))
	for _, d := range devices {
		if filter != "" && !strings.Contains(strings.ToLower(d.Name), filter) {
			continue
		}
		if d.IsPhone() {
			phones = append(phones, d)
		} else {
			others = append(others, d)
		}
	}
	candidates := append(phones, others...)
	for _, d := range candidates {
		mac := FormatBluetoothAddress(d.Address)
		if btName == "" && mac == cfg.LastBtAddr {
			continue // Already tried above
		}
		conn, err := DialBluetoothRFCOMM(d.Address)
		if err == nil {
			return &dialResult{
				conn:      conn,
				desc:      fmt.Sprintf("Bluetooth (%s / %s)", d.Name, mac),
				btAddrStr: mac,
			}, nil
		}
	}
	return nil, errors.New("ykDroid RFCOMM service not reachable on paired Bluetooth devices")
}

func printPairedBluetooth() {
	devices, err := ListPairedBluetoothDevices()
	if err != nil {
		fmt.Printf("  Failed to enumerate Bluetooth devices: %v\n", err)
		return
	}
	if len(devices) == 0 {
		fmt.Println("  None paired in Windows Bluetooth settings.")
		return
	}
	for _, d := range devices {
		kind := ""
		if d.IsPhone() {
			kind = " [Phone]"
		}
		fmt.Printf("  %-28s  %s%s\n", d.Name, FormatBluetoothAddress(d.Address), kind)
	}
}

func findUsbipExe(override string) string {
	if override != "" {
		if _, err := os.Stat(override); err == nil {
			return override
		}
		return ""
	}
	if p, err := exec.LookPath("usbip.exe"); err == nil {
		return p
	}
	candidates := []string{
		filepath.Join(os.Getenv("ProgramFiles"), "USBip", "usbip.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "usbip-win2", "usbip.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "usbip", "usbip.exe"),
		`C:\usbip\usbip.exe`,
	}
	for _, c := range candidates {
		if c != "" {
			if _, err := os.Stat(c); err == nil {
				return c
			}
		}
	}
	return ""
}

var portNumberRE = regexp.MustCompile(`(?i)port\s+0*(\d+)`)

func cleanupStaleYubiKeyPorts(usbipExe string) {
	out, err := exec.Command(usbipExe, "port").CombinedOutput()
	if err != nil {
		return
	}
	lines := strings.Split(string(out), "\n")
	var currentPort string
	for _, line := range lines {
		if m := portNumberRE.FindStringSubmatch(line); len(m) == 2 {
			currentPort = m[1]
		}
		if currentPort != "" && strings.Contains(strings.ToLower(line), "1050:0403") &&
			strings.Contains(strings.ToLower(line), "127.0.0.1") {
			detachUsbip(usbipExe, currentPort)
			currentPort = ""
		} else if currentPort != "" && strings.Contains(line, "usbip://127.0.0.1:") {
			detachUsbip(usbipExe, currentPort)
			currentPort = ""
		}
	}
}

func attachUsbip(usbipExe string, localPort int) (string, error) {
	args := []string{}
	if localPort != 3240 {
		args = append(args, "-t", strconv.Itoa(localPort))
	}
	args = append(args, "attach", "-r", "127.0.0.1", "-b", usbipBusID)
	out, err := exec.Command(usbipExe, args...).CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		return "", fmt.Errorf("%v (%s)", err, text)
	}
	if m := portNumberRE.FindStringSubmatch(text); len(m) == 2 {
		return m[1], nil
	}
	portOut, _ := exec.Command(usbipExe, "port").CombinedOutput()
	if m := portNumberRE.FindStringSubmatch(string(portOut)); len(m) == 2 {
		return m[1], nil
	}
	return "1", nil
}

func detachUsbip(usbipExe string, port string) {
	out, err := exec.Command(usbipExe, "detach", "-p", port).CombinedOutput()
	if err != nil {
		log.Printf("usbip detach -p %s warning: %v (%s)", port, err, strings.TrimSpace(string(out)))
	} else {
		log.Printf("Detached USB/IP port %s cleanly.", port)
	}
}
