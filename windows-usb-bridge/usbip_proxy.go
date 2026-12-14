package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	usbipVersion    uint16 = 0x0111
	opReqDevlist    uint16 = 0x8005
	opRepDevlist    uint16 = 0x0005
	opReqImport     uint16 = 0x8003
	opRepImport     uint16 = 0x0003
	usbipCmdSubmit  uint32 = 0x00000001
	usbipCmdUnlink  uint32 = 0x00000002
	usbipDirOut     uint32 = 0
	usbipHeaderSize        = 48
	usbipBusID             = "1-1"
	usbipDevPath           = "/sys/devices/virtual/ykdroid/1-1"
	vidYubico       uint16 = 0x1050
	pidYubiOtpFido  uint16 = 0x0403
	bcdDevice       uint16 = 0x0543
	usbSpeedFull    uint32 = 2
)

type PairGrant struct {
	DeviceID      []byte
	PersistentKey []byte
	DeviceName    string
}

type UsbIpProxy struct {
	tunnel      *WirelessTunnel
	verbose     bool
	onPairGrant func(PairGrant)
	mu          sync.Mutex
	active      net.Conn
	attach      chan struct{}
	closed      chan struct{}
}

func NewUsbIpProxy(tunnel *WirelessTunnel, verbose bool, onPairGrant func(PairGrant)) *UsbIpProxy {
	return &UsbIpProxy{
		tunnel:      tunnel,
		verbose:     verbose,
		onPairGrant: onPairGrant,
		attach:      make(chan struct{}, 1),
		closed:      make(chan struct{}),
	}
}

func BuildDevListReply() []byte {
	buf := make([]byte, 0, 332)
	buf = binary.BigEndian.AppendUint16(buf, usbipVersion)
	buf = binary.BigEndian.AppendUint16(buf, opRepDevlist)
	buf = binary.BigEndian.AppendUint32(buf, 0) // status OK
	buf = binary.BigEndian.AppendUint32(buf, 1) // 1 device
	buf = appendUsbIpDeviceInfo(buf)
	// Interface 0: HID Boot Keyboard (YubiKey OTP)
	buf = append(buf, 0x03, 0x01, 0x01, 0x00)
	// Interface 1: HID FIDO2 CTAPHID
	buf = append(buf, 0x03, 0x00, 0x00, 0x00)
	return buf
}

func BuildImportReply(ok bool) []byte {
	buf := make([]byte, 0, 320)
	buf = binary.BigEndian.AppendUint16(buf, usbipVersion)
	buf = binary.BigEndian.AppendUint16(buf, opRepImport)
	if !ok {
		buf = binary.BigEndian.AppendUint32(buf, 1)
		return buf
	}
	buf = binary.BigEndian.AppendUint32(buf, 0)
	buf = appendUsbIpDeviceInfo(buf)
	return buf
}

func appendUsbIpDeviceInfo(buf []byte) []byte {
	path := make([]byte, 256)
	copy(path, usbipDevPath)
	busid := make([]byte, 32)
	copy(busid, usbipBusID)
	buf = append(buf, path...)
	buf = append(buf, busid...)
	buf = binary.BigEndian.AppendUint32(buf, 1) // busnum
	buf = binary.BigEndian.AppendUint32(buf, 1) // devnum
	buf = binary.BigEndian.AppendUint32(buf, usbSpeedFull)
	buf = binary.BigEndian.AppendUint16(buf, vidYubico)
	buf = binary.BigEndian.AppendUint16(buf, pidYubiOtpFido)
	buf = binary.BigEndian.AppendUint16(buf, bcdDevice)
	buf = append(buf,
		0x00, // bDeviceClass
		0x00, // bDeviceSubClass
		0x00, // bDeviceProtocol
		0x01, // bConfigurationValue
		0x01, // bNumConfigurations
		0x02, // bNumInterfaces
	)
	return buf
}

func (p *UsbIpProxy) RunTunnelReader() error {
	defer close(p.closed)
	for {
		frame, err := p.tunnel.ReadFrame()
		if err != nil {
			p.closeActiveConn()
			return err
		}
		switch frame.Type {
		case TypePairGrant:
			if len(frame.Payload) >= deviceIDLen+pairKeyLen && p.onPairGrant != nil {
				grant := PairGrant{
					DeviceID:      append([]byte(nil), frame.Payload[:deviceIDLen]...),
					PersistentKey: append([]byte(nil), frame.Payload[deviceIDLen:deviceIDLen+pairKeyLen]...),
					DeviceName:    strings.TrimSpace(string(frame.Payload[deviceIDLen+pairKeyLen:])),
				}
				p.onPairGrant(grant)
			}
		case TypeAttached:
			select {
			case p.attach <- struct{}{}:
			default:
			}
		case TypePong:
		case TypePing:
			_ = p.tunnel.WriteFrame(TypePong, frame.Payload)
		case TypeUsbIp:
			if p.verbose && len(frame.Payload) >= usbipHeaderSize {
				logUsbIpReply(frame.Payload)
			}
			p.mu.Lock()
			conn := p.active
			p.mu.Unlock()
			if conn != nil {
				if err := writeAll(conn, frame.Payload); err != nil {
					log.Printf("local usbip write failed: %v", err)
					_ = conn.Close()
				}
			}
		}
	}
}

func (p *UsbIpProxy) RunKeepalive() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-p.closed:
			return
		case <-ticker.C:
			if err := p.tunnel.WriteFrame(TypePing, nil); err != nil {
				return
			}
		}
	}
}

func (p *UsbIpProxy) HandleLocalConn(conn net.Conn) {
	defer conn.Close()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	r := bufio.NewReaderSize(conn, 8192)
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return
	}
	version := binary.BigEndian.Uint16(hdr[0:2])
	code := binary.BigEndian.Uint16(hdr[2:4])
	if version != usbipVersion {
		log.Printf("unsupported usbip client version 0x%04x", version)
		return
	}

	switch code {
	case opReqDevlist:
		_ = writeAll(conn, BuildDevListReply())
		return
	case opReqImport:
		var busidRaw [32]byte
		if _, err := io.ReadFull(r, busidRaw[:]); err != nil {
			return
		}
		busid := strings.TrimRight(string(busidRaw[:]), "\x00")
		if busid != usbipBusID {
			_ = writeAll(conn, BuildImportReply(false))
			return
		}
		select {
		case <-p.attach:
		default:
		}
		if err := p.tunnel.WriteFrame(TypeAttach, nil); err != nil {
			_ = writeAll(conn, BuildImportReply(false))
			return
		}
		select {
		case <-p.attach:
		case <-p.closed:
			_ = writeAll(conn, BuildImportReply(false))
			return
		case <-time.After(10 * time.Second):
			_ = writeAll(conn, BuildImportReply(false))
			return
		}

		p.mu.Lock()
		prev := p.active
		p.active = conn
		p.mu.Unlock()
		if prev != nil {
			_ = prev.Close()
		}
		if err := writeAll(conn, BuildImportReply(true)); err != nil {
			return
		}
		log.Printf("Windows USB/IP host attached virtual YubiKey 5 (1050:0403, busid %s)", busid)

		p.forwardLocalUrbs(r)

		p.mu.Lock()
		if p.active == conn {
			p.active = nil
		}
		p.mu.Unlock()
		_ = p.tunnel.WriteFrame(TypeDetach, nil)
		log.Printf("Windows USB/IP host detached virtual YubiKey")
	default:
		log.Printf("unsupported usbip op code 0x%04x", code)
	}
}

func (p *UsbIpProxy) forwardLocalUrbs(r *bufio.Reader) {
	var urbHdr [usbipHeaderSize]byte
	for {
		if _, err := io.ReadFull(r, urbHdr[:]); err != nil {
			return
		}
		cmd := binary.BigEndian.Uint32(urbHdr[0:4])
		var full []byte
		if cmd == usbipCmdSubmit {
			dir := binary.BigEndian.Uint32(urbHdr[12:16])
			tlen := binary.BigEndian.Uint32(urbHdr[24:28])
			if tlen > 65000 {
				log.Printf("rejecting oversized URB transfer_buffer_length=%d", tlen)
				return
			}
			if dir == usbipDirOut && tlen > 0 {
				full = make([]byte, usbipHeaderSize+int(tlen))
				copy(full[:usbipHeaderSize], urbHdr[:])
				if _, err := io.ReadFull(r, full[usbipHeaderSize:]); err != nil {
					return
				}
			} else {
				full = make([]byte, usbipHeaderSize)
				copy(full, urbHdr[:])
			}
		} else if cmd == usbipCmdUnlink {
			full = make([]byte, usbipHeaderSize)
			copy(full, urbHdr[:])
		} else {
			log.Printf("unknown USB/IP URB command 0x%08x", cmd)
			return
		}
		if p.verbose {
			logUsbIpRequest(full)
		}
		if err := p.tunnel.WriteFrame(TypeUsbIp, full); err != nil {
			return
		}
	}
}

func logUsbIpRequest(pkt []byte) {
	cmd := binary.BigEndian.Uint32(pkt[0:4])
	seq := binary.BigEndian.Uint32(pkt[4:8])
	dir := binary.BigEndian.Uint32(pkt[12:16])
	ep := binary.BigEndian.Uint32(pkt[16:20])
	tlen := binary.BigEndian.Uint32(pkt[24:28])
	if cmd == usbipCmdUnlink {
		target := binary.BigEndian.Uint32(pkt[20:24])
		log.Printf("[USBIP -> phone] UNLINK seq=%d target=%d ep=%d", seq, target, ep)
		return
	}
	if ep == 0 {
		log.Printf("[USBIP -> phone] CTRL seq=%d dir=%d len=%d bmReq=0x%02x bReq=0x%02x wVal=0x%04x wIdx=0x%04x wLen=%d",
			seq, dir, tlen, pkt[40], pkt[41],
			binary.LittleEndian.Uint16(pkt[42:44]), binary.LittleEndian.Uint16(pkt[44:46]),
			binary.LittleEndian.Uint16(pkt[46:48]))
	} else if ep == 2 && dir == usbipDirOut && len(pkt) >= usbipHeaderSize+8 {
		cid := binary.BigEndian.Uint32(pkt[48:52])
		hidCmd := pkt[52]
		ctapOp := pkt[55]
		log.Printf("[USBIP -> phone] FIDO OUT seq=%d len=%d cid=0x%08x hidCmd=0x%02x ctap0=0x%02x",
			seq, tlen, cid, hidCmd, ctapOp)
	} else {
		log.Printf("[USBIP -> phone] SUBMIT seq=%d ep=%d dir=%d len=%d", seq, ep, dir, tlen)
	}
}

func logUsbIpReply(pkt []byte) {
	cmd := binary.BigEndian.Uint32(pkt[0:4])
	seq := binary.BigEndian.Uint32(pkt[4:8])
	status := int32(binary.BigEndian.Uint32(pkt[20:24]))
	actual := binary.BigEndian.Uint32(pkt[24:28])
	if cmd == 4 {
		log.Printf("[USBIP <- phone] RET_UNLINK seq=%d status=%d", seq, status)
		return
	}
	if actual == 64 && len(pkt) >= usbipHeaderSize+8 {
		cid := binary.BigEndian.Uint32(pkt[48:52])
		hidCmd := pkt[52]
		ctapSt := pkt[55]
		log.Printf("[USBIP <- phone] RET_SUBMIT(FIDO) seq=%d status=%d actual=%d cid=0x%08x hidCmd=0x%02x b0=0x%02x",
			seq, status, actual, cid, hidCmd, ctapSt)
	} else {
		log.Printf("[USBIP <- phone] RET_SUBMIT seq=%d status=%d actual=%d payload=%d",
			seq, status, actual, len(pkt)-usbipHeaderSize)
	}
}

func (p *UsbIpProxy) closeActiveConn() {
	p.mu.Lock()
	conn := p.active
	p.active = nil
	p.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return errors.New("short write")
		}
		data = data[n:]
	}
	return nil
}
