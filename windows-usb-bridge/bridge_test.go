package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path/filepath"
	"testing"
)

func TestTunnelCodeAndPersistentKeyHandshakes(t *testing.T) {
	clientID := make([]byte, clientIDLen)
	_, _ = io.ReadFull(rand.Reader, clientID)

	// 1. One-time code handshake
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	srvCh := make(chan *WirelessTunnel, 1)
	errCh := make(chan error, 1)
	go func() {
		srv, mode, id, err := AcceptTunnelServer(c2, func(m byte, cid []byte) []byte {
			if m == AuthModeCode {
				return []byte("490501")
			}
			return nil
		})
		if err != nil {
			errCh <- err
			return
		}
		if mode != AuthModeCode || !bytes.Equal(id, clientID) {
			errCh <- errors.New("unexpected mode or clientID")
			return
		}
		srvCh <- srv
	}()

	cli, err := DialTunnelWithCode(c1, clientID, "490 501")
	if err != nil {
		t.Fatalf("DialTunnelWithCode failed: %v", err)
	}
	var srv *WirelessTunnel
	select {
	case err := <-errCh:
		t.Fatalf("AcceptTunnelServer failed: %v", err)
	case srv = <-srvCh:
	}

	go func() {
		if err := cli.WriteFrame(TypePing, []byte{1, 2, 3}); err != nil {
			t.Errorf("WriteFrame failed: %v", err)
		}
	}()
	f, err := srv.ReadFrame()
	if err != nil || f.Type != TypePing || !bytes.Equal(f.Payload, []byte{1, 2, 3}) {
		t.Fatalf("unexpected frame: %+v err=%v", f, err)
	}

	// 2. Persistent 256-bit key handshake
	persistKey := make([]byte, pairKeyLen)
	_, _ = io.ReadFull(rand.Reader, persistKey)
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()

	srvCh2 := make(chan *WirelessTunnel, 1)
	go func() {
		s, _, _, err := AcceptTunnelServer(p2, func(m byte, cid []byte) []byte {
			if m == AuthModePersistent && bytes.Equal(cid, clientID) {
				return append([]byte(nil), persistKey...)
			}
			return nil
		})
		if err == nil {
			srvCh2 <- s
		}
	}()
	cli2, err := DialTunnelWithKey(p1, clientID, persistKey)
	if err != nil {
		t.Fatalf("DialTunnelWithKey failed: %v", err)
	}
	srv2 := <-srvCh2
	go func() { _ = cli2.WriteFrame(TypePong, []byte{9}) }()
	f2, err := srv2.ReadFrame()
	if err != nil || f2.Type != TypePong || !bytes.Equal(f2.Payload, []byte{9}) {
		t.Fatalf("unexpected persistent frame: %+v err=%v", f2, err)
	}
}

func TestTunnelRejectsClosedPairing(t *testing.T) {
	clientID := make([]byte, clientIDLen)
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		_, _, _, _ = AcceptTunnelServer(c2, func(m byte, cid []byte) []byte { return nil })
		_ = c2.Close()
	}()

	_, err := DialTunnelWithCode(c1, clientID, "123456")
	var hsErr *HandshakeStatusError
	if !errors.As(err, &hsErr) || hsErr.Status != HandshakePairingClosed {
		t.Fatalf("expected HandshakePairingClosed, got %v", err)
	}
}

func TestParseDiscoveryAnnounce(t *testing.T) {
	dev, ok := ParseDiscoveryAnnounce("YKDROID_ANNOUNCE_V1|0123456789abcdef0123456789abcdef|32400|1|MI 9", "10.183.226.218")
	if !ok {
		t.Fatal("failed to parse discovery announce")
	}
	if dev.Addr() != "10.183.226.218:32400" || dev.Name != "MI 9" || !dev.PairingOpen {
		t.Fatalf("unexpected device: %+v", dev)
	}
}

func TestConfigPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "paired.json")
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	id1, err := cfg.ClientID()
	if err != nil || len(id1) != clientIDLen {
		t.Fatalf("bad clientID: %v", err)
	}
	cfg.DeviceName = "MI 9"
	cfg.LastWifiAddr = "10.183.226.218:32400"
	if err := SaveConfig(path, cfg); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}
	cfg2, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	if cfg2.ClientIDHex != cfg.ClientIDHex || cfg2.DeviceName != "MI 9" || cfg2.LastWifiAddr != "10.183.226.218:32400" {
		t.Fatalf("config mismatch after reload: %+v", cfg2)
	}
}

func TestUsbIpDevListAndImportSizes(t *testing.T) {
	devList := BuildDevListReply()
	if len(devList) != 12+312+8 {
		t.Fatalf("unexpected OP_REP_DEVLIST length %d", len(devList))
	}
	if binary.BigEndian.Uint16(devList[0:2]) != usbipVersion {
		t.Fatalf("bad version")
	}
	if binary.BigEndian.Uint16(devList[2:4]) != opRepDevlist {
		t.Fatalf("bad op code")
	}
	imp := BuildImportReply(true)
	if len(imp) != 8+312 {
		t.Fatalf("unexpected OP_REP_IMPORT length %d", len(imp))
	}
}

func TestSockAddrBthLayout(t *testing.T) {
	addr, err := ParseBluetoothAddress("AA:BB:CC:DD:EE:FF")
	if err != nil {
		t.Fatalf("ParseBluetoothAddress failed: %v", err)
	}
	if got := FormatBluetoothAddress(addr); got != "AA:BB:CC:DD:EE:FF" {
		t.Fatalf("roundtrip MAC mismatch: %s", got)
	}
	sa := buildSockAddrBth(addr, ykDroidServiceGUID, 0)
	if len(sa) != 30 {
		t.Fatalf("SOCKADDR_BTH must be 30 bytes, got %d", len(sa))
	}
}

func TestUsbIpProxyDevListLoopback(t *testing.T) {
	clientID := make([]byte, clientIDLen)
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	srvCh := make(chan *WirelessTunnel, 1)
	go func() {
		srv, _, _, err := AcceptTunnelServer(c2, func(m byte, cid []byte) []byte { return []byte("999999") })
		if err == nil {
			srvCh <- srv
		}
	}()
	cli, err := DialTunnelWithCode(c1, clientID, "999999")
	if err != nil {
		t.Fatalf("handshake failed: %v", err)
	}
	<-srvCh

	proxy := NewUsbIpProxy(cli, false, nil)
	localClient, localServer := net.Pipe()
	defer localClient.Close()
	go proxy.HandleLocalConn(localServer)

	req := make([]byte, 8)
	binary.BigEndian.PutUint16(req[0:2], usbipVersion)
	binary.BigEndian.PutUint16(req[2:4], opReqDevlist)
	if _, err := localClient.Write(req); err != nil {
		t.Fatalf("write devlist req: %v", err)
	}
	resp, err := io.ReadAll(localClient)
	if err != nil {
		t.Fatalf("read devlist resp: %v", err)
	}
	if len(resp) != 332 {
		t.Fatalf("expected 332 byte OP_REP_DEVLIST, got %d", len(resp))
	}
}
