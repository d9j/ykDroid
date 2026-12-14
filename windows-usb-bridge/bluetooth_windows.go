//go:build windows

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

const (
	afBth           = 32
	sockStream      = 1
	bthProtoRfcomm  = 3
	invalidSocket   = ^uintptr(0)
	socketError     = ^uintptr(0) // -1 as uintptr on 64-bit / 32-bit
	bthDevClassMask = 0x1f00
	bthMajorPhone   = 0x0200
)

// ykDroid RFCOMM Service UUID: e7d3b420-8a19-4c5e-9f21-796b44726f69
var ykDroidServiceGUID = [16]byte{
	0x20, 0xb4, 0xd3, 0xe7, // Data1: 0xe7d3b420 LE
	0x19, 0x8a, // Data2: 0x8a19 LE
	0x5e, 0x4c, // Data3: 0x4c5e LE
	0x9f, 0x21, 0x79, 0x6b, 0x44, 0x72, 0x6f, 0x69, // Data4
}

var (
	wsaOnce             sync.Once
	wsaInitErr          error
	ws2DLL              = syscall.NewLazyDLL("ws2_32.dll")
	procWSAStartup      = ws2DLL.NewProc("WSAStartup")
	procSocket          = ws2DLL.NewProc("socket")
	procConnect         = ws2DLL.NewProc("connect")
	procRecv            = ws2DLL.NewProc("recv")
	procSend            = ws2DLL.NewProc("send")
	procClosesocket     = ws2DLL.NewProc("closesocket")
	procShutdown        = ws2DLL.NewProc("shutdown")
	procWSAGetLastError = ws2DLL.NewProc("WSAGetLastError")

	bthPropsDLL               = syscall.NewLazyDLL("bthprops.cpl")
	procBthFindFirstDevice    = bthPropsDLL.NewProc("BluetoothFindFirstDevice")
	procBthFindNextDevice     = bthPropsDLL.NewProc("BluetoothFindNextDevice")
	procBthFindDeviceClose    = bthPropsDLL.NewProc("BluetoothFindDeviceClose")
)

type BluetoothDevice struct {
	Name          string
	Address       uint64
	ClassOfDevice uint32
	Connected     bool
	Authenticated bool
}

func (d BluetoothDevice) IsPhone() bool {
	return (d.ClassOfDevice & bthDevClassMask) == bthMajorPhone
}

func FormatBluetoothAddress(addr uint64) string {
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X",
		(addr>>40)&0xff, (addr>>32)&0xff, (addr>>24)&0xff,
		(addr>>16)&0xff, (addr>>8)&0xff, addr&0xff)
}

func ParseBluetoothAddress(mac string) (uint64, error) {
	cleaned := strings.NewReplacer(":", "", "-", "", " ", "").Replace(strings.TrimSpace(mac))
	if len(cleaned) != 12 {
		return 0, fmt.Errorf("invalid Bluetooth MAC address %q (expected AA:BB:CC:DD:EE:FF)", mac)
	}
	v, err := strconv.ParseUint(cleaned, 16, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid Bluetooth MAC address %q: %w", mac, err)
	}
	return v, nil
}

func ensureWSA() error {
	wsaOnce.Do(func() {
		var wsaData [512]byte
		r1, _, _ := procWSAStartup.Call(0x0202, uintptr(unsafe.Pointer(&wsaData[0])))
		if r1 != 0 {
			wsaInitErr = fmt.Errorf("WSAStartup failed with error %d", r1)
		}
	})
	return wsaInitErr
}

// buildSockAddrBth packs Windows SOCKADDR_BTH (30 bytes, 1-byte packed per ws2bth.h).
func buildSockAddrBth(addr uint64, serviceGUID [16]byte, port uint32) [30]byte {
	var sa [30]byte
	binary.LittleEndian.PutUint16(sa[0:2], afBth)
	binary.LittleEndian.PutUint64(sa[2:10], addr)
	copy(sa[10:26], serviceGUID[:])
	binary.LittleEndian.PutUint32(sa[26:30], port)
	return sa
}

// ListPairedBluetoothDevices enumerates remembered/authenticated Bluetooth devices on Windows.
func ListPairedBluetoothDevices() ([]BluetoothDevice, error) {
	// BLUETOOTH_DEVICE_SEARCH_PARAMS (40 bytes on amd64; 32 bytes on 386)
	type bthSearchParams struct {
		dwSize               uint32
		fReturnAuthenticated int32
		fReturnRemembered    int32
		fReturnUnknown       int32
		fReturnConnected     int32
		fIssueInquiry        int32
		cTimeoutMultiplier   byte
		hRadio               uintptr
	}

	params := bthSearchParams{
		fReturnAuthenticated: 1,
		fReturnRemembered:    1,
		fReturnConnected:     1,
	}
	params.dwSize = uint32(unsafe.Sizeof(params))

	// BLUETOOTH_DEVICE_INFO (560 bytes on Windows)
	var devInfo [560]byte
	binary.LittleEndian.PutUint32(devInfo[0:4], uint32(len(devInfo)))

	handle, _, err := procBthFindFirstDevice.Call(
		uintptr(unsafe.Pointer(&params)),
		uintptr(unsafe.Pointer(&devInfo[0])),
	)
	if handle == 0 {
		// ERROR_NO_MORE_ITEMS (259) means zero paired devices
		if errno, ok := err.(syscall.Errno); ok && errno == 259 {
			return nil, nil
		}
		return nil, fmt.Errorf("BluetoothFindFirstDevice failed: %w", err)
	}
	defer procBthFindDeviceClose.Call(handle)

	var devices []BluetoothDevice
	for {
		addr := binary.LittleEndian.Uint64(devInfo[8:16])
		cod := binary.LittleEndian.Uint32(devInfo[16:20])
		connected := binary.LittleEndian.Uint32(devInfo[20:24]) != 0
		authenticated := binary.LittleEndian.Uint32(devInfo[28:32]) != 0
		name := decodeUTF16Z(devInfo[64:560])
		devices = append(devices, BluetoothDevice{
			Name:          name,
			Address:       addr,
			ClassOfDevice: cod,
			Connected:     connected,
			Authenticated: authenticated,
		})

		clear(devInfo[:])
		binary.LittleEndian.PutUint32(devInfo[0:4], uint32(len(devInfo)))
		ok, _, _ := procBthFindNextDevice.Call(handle, uintptr(unsafe.Pointer(&devInfo[0])))
		if ok == 0 {
			break
		}
	}
	return devices, nil
}

func decodeUTF16Z(raw []byte) string {
	u16 := make([]uint16, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		v := binary.LittleEndian.Uint16(raw[i : i+2])
		if v == 0 {
			break
		}
		u16 = append(u16, v)
	}
	return syscall.UTF16ToString(u16)
}

type BluetoothConn struct {
	sock   uintptr
	mu     sync.Mutex
	closed bool
}

func DialBluetoothRFCOMM(addr uint64) (*BluetoothConn, error) {
	if err := ensureWSA(); err != nil {
		return nil, err
	}
	sock, _, _ := procSocket.Call(afBth, sockStream, bthProtoRfcomm)
	if sock == invalidSocket {
		code, _, _ := procWSAGetLastError.Call()
		return nil, fmt.Errorf("Bluetooth socket() failed: WSA error %d", code)
	}
	sa := buildSockAddrBth(addr, ykDroidServiceGUID, 0) // port=0 => SDP lookup by serviceClassId
	r1, _, _ := procConnect.Call(sock, uintptr(unsafe.Pointer(&sa[0])), uintptr(len(sa)))
	if int32(r1) != 0 {
		code, _, _ := procWSAGetLastError.Call()
		procClosesocket.Call(sock)
		return nil, fmt.Errorf("Bluetooth RFCOMM connect to %s failed: WSA error %d", FormatBluetoothAddress(addr), code)
	}
	return &BluetoothConn{sock: sock}, nil
}

func (c *BluetoothConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	r1, _, _ := procRecv.Call(c.sock, uintptr(unsafe.Pointer(&p[0])), uintptr(len(p)), 0)
	n := int32(r1)
	if n == 0 {
		return 0, io.EOF
	}
	if n < 0 {
		code, _, _ := procWSAGetLastError.Call()
		return 0, fmt.Errorf("Bluetooth recv failed: WSA error %d", code)
	}
	return int(n), nil
}

func (c *BluetoothConn) Write(p []byte) (int, error) {
	total := 0
	for total < len(p) {
		chunk := p[total:]
		r1, _, _ := procSend.Call(c.sock, uintptr(unsafe.Pointer(&chunk[0])), uintptr(len(chunk)), 0)
		n := int32(r1)
		if n <= 0 {
			code, _, _ := procWSAGetLastError.Call()
			return total, fmt.Errorf("Bluetooth send failed: WSA error %d", code)
		}
		total += int(n)
	}
	return total, nil
}

func (c *BluetoothConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	procShutdown.Call(c.sock, 2) // SD_BOTH
	r1, _, _ := procClosesocket.Call(c.sock)
	if int32(r1) != 0 {
		return errors.New("Bluetooth closesocket failed")
	}
	return nil
}
