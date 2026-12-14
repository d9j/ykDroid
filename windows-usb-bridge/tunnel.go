package main

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
)

const (
	AuthModeCode       byte = 0x01
	AuthModePersistent byte = 0x02

	HandshakeOK            byte = 0x00
	HandshakePairingClosed byte = 0x01
	HandshakeUnknownClient byte = 0x02

	TypeAttach     byte = 0x01
	TypeAttached   byte = 0x02
	TypeDetach     byte = 0x03
	TypeUsbIp      byte = 0x04
	TypePing       byte = 0x05
	TypePong       byte = 0x06
	TypePairGrant  byte = 0x07
	TypeClientInfo byte = 0x08

	maxPayloadSize = 65535
	clientIDLen    = 16
	deviceIDLen    = 16
	pairKeyLen     = 32
	pubKeyLen      = 65
	nonceLen       = 32
	authLen        = 32
	gcmTagLen      = 16
)

var (
	tunnelMagic = []byte("YKUSBIP2")
	infoC2S     = []byte("ykdroid-usbip-c2s")
	infoS2C     = []byte("ykdroid-usbip-s2c")
	infoSrvAuth = []byte("ykdroid-usbip-srv-auth")
	infoCliAuth = []byte("ykdroid-usbip-cli-auth")
)

type HandshakeStatusError struct {
	Status  byte
	Message string
}

func (e *HandshakeStatusError) Error() string { return e.Message }

type Frame struct {
	Type    byte
	Payload []byte
}

type WirelessTunnel struct {
	r       *bufio.Reader
	w       *bufio.Writer
	sendGCM cipher.AEAD
	recvGCM cipher.AEAD
	sendSeq uint64
	recvSeq uint64
	rmu     sync.Mutex
	wmu     sync.Mutex
	closed  bool
}

func NormalizePairingCode(code string) string {
	var b strings.Builder
	for _, r := range code {
		if r != ' ' && r != '\t' && r != '\r' && r != '\n' && r != '-' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func DialTunnelWithCode(rw io.ReadWriter, clientID []byte, pairingCode string) (*WirelessTunnel, error) {
	code := NormalizePairingCode(pairingCode)
	if code == "" {
		return nil, errors.New("pairing code must not be empty")
	}
	secret := []byte(code)
	defer wipeBytes(secret)
	return dialTunnelClient(rw, AuthModeCode, clientID, secret)
}

func DialTunnelWithKey(rw io.ReadWriter, clientID []byte, persistentKey []byte) (*WirelessTunnel, error) {
	if len(persistentKey) != pairKeyLen {
		return nil, fmt.Errorf("invalid persistent key length %d", len(persistentKey))
	}
	return dialTunnelClient(rw, AuthModePersistent, clientID, persistentKey)
}

func dialTunnelClient(rw io.ReadWriter, authMode byte, clientID []byte, authSecret []byte) (*WirelessTunnel, error) {
	if len(clientID) != clientIDLen {
		return nil, fmt.Errorf("invalid clientID length %d", len(clientID))
	}
	br := bufio.NewReaderSize(rw, 8192)
	bw := bufio.NewWriterSize(rw, 8192)

	curve := ecdh.P256()
	clientPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate P-256 key: %w", err)
	}
	clientPub := clientPriv.PublicKey().Bytes()
	if len(clientPub) != pubKeyLen {
		return nil, fmt.Errorf("unexpected P-256 pubkey len %d", len(clientPub))
	}
	clientNonce := make([]byte, nonceLen)
	if _, err := io.ReadFull(rand.Reader, clientNonce); err != nil {
		return nil, err
	}

	// ClientHello: MAGIC(8) || authMode(1) || clientID(16) || clientPub(65) || clientNonce(32)
	hello := make([]byte, 0, len(tunnelMagic)+1+clientIDLen+pubKeyLen+nonceLen)
	hello = append(hello, tunnelMagic...)
	hello = append(hello, authMode)
	hello = append(hello, clientID...)
	hello = append(hello, clientPub...)
	hello = append(hello, clientNonce...)
	if _, err := bw.Write(hello); err != nil {
		return nil, err
	}
	if err := bw.Flush(); err != nil {
		return nil, err
	}

	// Server status header: MAGIC(8) || status(1)
	srvHdr := make([]byte, len(tunnelMagic)+1)
	if _, err := io.ReadFull(br, srvHdr); err != nil {
		return nil, fmt.Errorf("read server hello: %w", err)
	}
	if !hmac.Equal(srvHdr[:len(tunnelMagic)], tunnelMagic) {
		return nil, errors.New("unexpected protocol header from phone (ensure ykDroid is updated)")
	}
	status := srvHdr[len(tunnelMagic)]
	if status != HandshakeOK {
		if status == HandshakeUnknownClient {
			return nil, &HandshakeStatusError{
				Status:  status,
				Message: "phone does not recognize this paired PC (tap 'Pair another PC' on phone and run with --pair)",
			}
		}
		return nil, &HandshakeStatusError{
			Status:  status,
			Message: "pairing mode is not open on the phone (tap 'Pair another PC' on ykDroid)",
		}
	}

	// Remainder of ServerHello: serverPub(65) || serverNonce(32) || serverAuth(32)
	srvBody := make([]byte, pubKeyLen+nonceLen+authLen)
	if _, err := io.ReadFull(br, srvBody); err != nil {
		return nil, fmt.Errorf("read server hello body: %w", err)
	}
	serverPubBytes := srvBody[:pubKeyLen]
	serverNonce := srvBody[pubKeyLen : pubKeyLen+nonceLen]
	recvServerAuth := srvBody[pubKeyLen+nonceLen:]

	serverPub, err := curve.NewPublicKey(serverPubBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid server P-256 public key: %w", err)
	}
	shared, err := clientPriv.ECDH(serverPub)
	if err != nil {
		return nil, fmt.Errorf("ECDH failed: %w", err)
	}
	defer wipeBytes(shared)

	c2sKey, s2cKey, serverAuth, clientAuth := deriveTunnelKeys(
		shared, authSecret, authMode, clientID, clientPub, clientNonce, serverPubBytes, serverNonce)
	defer wipeBytes(serverAuth)
	defer wipeBytes(clientAuth)

	if !hmac.Equal(recvServerAuth, serverAuth) {
		wipeBytes(c2sKey)
		wipeBytes(s2cKey)
		return nil, errors.New("authentication rejected (wrong pairing code or mismatched key)")
	}

	if _, err := bw.Write(clientAuth); err != nil {
		wipeBytes(c2sKey)
		wipeBytes(s2cKey)
		return nil, err
	}
	if err := bw.Flush(); err != nil {
		wipeBytes(c2sKey)
		wipeBytes(s2cKey)
		return nil, err
	}

	sendGCM, err := newAESGCM(c2sKey)
	wipeBytes(c2sKey)
	if err != nil {
		wipeBytes(s2cKey)
		return nil, err
	}
	recvGCM, err := newAESGCM(s2cKey)
	wipeBytes(s2cKey)
	if err != nil {
		return nil, err
	}

	return &WirelessTunnel{
		r:       br,
		w:       bw,
		sendGCM: sendGCM,
		recvGCM: recvGCM,
	}, nil
}

func AcceptTunnelServer(rw io.ReadWriter, resolve func(authMode byte, clientID []byte) []byte) (*WirelessTunnel, byte, []byte, error) {
	br := bufio.NewReaderSize(rw, 8192)
	bw := bufio.NewWriterSize(rw, 8192)

	clientHello := make([]byte, len(tunnelMagic)+1+clientIDLen+pubKeyLen+nonceLen)
	if _, err := io.ReadFull(br, clientHello); err != nil {
		return nil, 0, nil, err
	}
	if !hmac.Equal(clientHello[:len(tunnelMagic)], tunnelMagic) {
		return nil, 0, nil, errors.New("unexpected protocol header")
	}
	pos := len(tunnelMagic)
	authMode := clientHello[pos]
	pos++
	clientID := append([]byte(nil), clientHello[pos:pos+clientIDLen]...)
	pos += clientIDLen
	clientPubBytes := clientHello[pos : pos+pubKeyLen]
	pos += pubKeyLen
	clientNonce := clientHello[pos : pos+nonceLen]

	secret := resolve(authMode, clientID)
	if len(secret) == 0 {
		reject := HandshakePairingClosed
		if authMode == AuthModePersistent {
			reject = HandshakeUnknownClient
		}
		_, _ = bw.Write(tunnelMagic)
		_ = bw.WriteByte(reject)
		_ = bw.Flush()
		return nil, authMode, clientID, &HandshakeStatusError{Status: reject, Message: "rejected by server"}
	}
	defer wipeBytes(secret)

	curve := ecdh.P256()
	serverPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, authMode, clientID, err
	}
	serverPubBytes := serverPriv.PublicKey().Bytes()
	serverNonce := make([]byte, nonceLen)
	if _, err := io.ReadFull(rand.Reader, serverNonce); err != nil {
		return nil, authMode, clientID, err
	}
	clientPub, err := curve.NewPublicKey(clientPubBytes)
	if err != nil {
		return nil, authMode, clientID, err
	}
	shared, err := serverPriv.ECDH(clientPub)
	if err != nil {
		return nil, authMode, clientID, err
	}
	defer wipeBytes(shared)

	c2sKey, s2cKey, serverAuth, clientAuth := deriveTunnelKeys(
		shared, secret, authMode, clientID, clientPubBytes, clientNonce, serverPubBytes, serverNonce)
	defer wipeBytes(serverAuth)
	defer wipeBytes(clientAuth)

	resp := make([]byte, 0, len(tunnelMagic)+1+pubKeyLen+nonceLen+authLen)
	resp = append(resp, tunnelMagic...)
	resp = append(resp, HandshakeOK)
	resp = append(resp, serverPubBytes...)
	resp = append(resp, serverNonce...)
	resp = append(resp, serverAuth...)
	if _, err := bw.Write(resp); err != nil {
		wipeBytes(c2sKey)
		wipeBytes(s2cKey)
		return nil, authMode, clientID, err
	}
	if err := bw.Flush(); err != nil {
		wipeBytes(c2sKey)
		wipeBytes(s2cKey)
		return nil, authMode, clientID, err
	}

	recvClientAuth := make([]byte, authLen)
	if _, err := io.ReadFull(br, recvClientAuth); err != nil {
		wipeBytes(c2sKey)
		wipeBytes(s2cKey)
		return nil, authMode, clientID, err
	}
	if !hmac.Equal(recvClientAuth, clientAuth) {
		wipeBytes(c2sKey)
		wipeBytes(s2cKey)
		return nil, authMode, clientID, errors.New("invalid credentials")
	}

	sendGCM, err := newAESGCM(s2cKey)
	wipeBytes(s2cKey)
	if err != nil {
		wipeBytes(c2sKey)
		return nil, authMode, clientID, err
	}
	recvGCM, err := newAESGCM(c2sKey)
	wipeBytes(c2sKey)
	if err != nil {
		return nil, authMode, clientID, err
	}
	return &WirelessTunnel{
		r:       br,
		w:       bw,
		sendGCM: sendGCM,
		recvGCM: recvGCM,
	}, authMode, clientID, nil
}

func (t *WirelessTunnel) WriteFrame(frameType byte, payload []byte) error {
	if len(payload) > maxPayloadSize {
		return fmt.Errorf("frame payload too large: %d", len(payload))
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	if t.closed {
		return errors.New("tunnel closed")
	}
	seq := t.sendSeq
	t.sendSeq++

	plain := make([]byte, 1+len(payload))
	plain[0] = frameType
	copy(plain[1:], payload)
	defer wipeBytes(plain)

	var nonce [12]byte
	var aad [8]byte
	binary.BigEndian.PutUint64(nonce[4:], seq)
	binary.BigEndian.PutUint64(aad[:], seq)

	ct := t.sendGCM.Seal(nil, nonce[:], plain, aad[:])
	frame := make([]byte, 4+len(ct))
	binary.BigEndian.PutUint32(frame[0:4], uint32(len(ct)))
	copy(frame[4:], ct)
	if _, err := t.w.Write(frame); err != nil {
		return err
	}
	return t.w.Flush()
}

func (t *WirelessTunnel) ReadFrame() (Frame, error) {
	t.rmu.Lock()
	defer t.rmu.Unlock()
	if t.closed {
		return Frame{}, io.EOF
	}
	var hdr [4]byte
	if _, err := io.ReadFull(t.r, hdr[:]); err != nil {
		return Frame{}, err
	}
	ctLen := binary.BigEndian.Uint32(hdr[:])
	if ctLen < 1+gcmTagLen || ctLen > 1+maxPayloadSize+gcmTagLen {
		return Frame{}, fmt.Errorf("invalid frame length: %d", ctLen)
	}
	ct := make([]byte, ctLen)
	if _, err := io.ReadFull(t.r, ct); err != nil {
		return Frame{}, err
	}
	seq := t.recvSeq
	t.recvSeq++

	var nonce [12]byte
	var aad [8]byte
	binary.BigEndian.PutUint64(nonce[4:], seq)
	binary.BigEndian.PutUint64(aad[:], seq)

	plain, err := t.recvGCM.Open(nil, nonce[:], ct, aad[:])
	if err != nil {
		return Frame{}, fmt.Errorf("frame authentication failed: %w", err)
	}
	out := make([]byte, len(plain)-1)
	copy(out, plain[1:])
	ft := plain[0]
	wipeBytes(plain)
	return Frame{Type: ft, Payload: out}, nil
}

func (t *WirelessTunnel) MarkClosed() {
	t.wmu.Lock()
	t.closed = true
	t.wmu.Unlock()
}

func deriveTunnelKeys(shared, authSecret []byte, authMode byte, clientID, clientPub, clientNonce, serverPub, serverNonce []byte) (c2s, s2c, srvAuth, cliAuth []byte) {
	h := sha256.New()
	h.Write(tunnelMagic)
	h.Write([]byte{authMode})
	h.Write(clientID)
	h.Write(clientPub)
	h.Write(clientNonce)
	h.Write(serverPub)
	h.Write(serverNonce)
	salt := h.Sum(nil)

	ikm := make([]byte, len(shared)+len(authSecret))
	copy(ikm, shared)
	copy(ikm[len(shared):], authSecret)
	defer wipeBytes(ikm)

	prk := hmacSHA256(salt, ikm)
	defer wipeBytes(prk)

	c2s = hkdfExpand(prk, infoC2S, 32)
	s2c = hkdfExpand(prk, infoS2C, 32)
	srvAuth = hkdfExpand(prk, infoSrvAuth, 32)
	cliAuth = hkdfExpand(prk, infoCliAuth, 32)
	return
}

func hkdfExpand(prk, info []byte, length int) []byte {
	out := make([]byte, 0, length)
	var prev []byte
	for block := byte(1); len(out) < length; block++ {
		mac := hmac.New(sha256.New, prk)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{block})
		prev = mac.Sum(nil)
		need := length - len(out)
		if need > len(prev) {
			need = len(prev)
		}
		out = append(out, prev[:need]...)
	}
	wipeBytes(prev)
	return out
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
