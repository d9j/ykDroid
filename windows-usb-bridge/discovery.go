package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	discoveryUDPPort        = 32401
	discoveryMulticastGroup = "239.255.79.75"
	discoveryProbePayload   = "YKDROID_DISCOVER_V1"
	discoveryAnnouncePrefix = "YKDROID_ANNOUNCE_V1|"
)

type DiscoveredDevice struct {
	IP          string
	Port        int
	DeviceIDHex string
	Name        string
	PairingOpen bool
}

func (d DiscoveredDevice) Addr() string {
	return fmt.Sprintf("%s:%d", d.IP, d.Port)
}

func ParseDiscoveryAnnounce(raw string, senderIP string) (DiscoveredDevice, bool) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, discoveryAnnouncePrefix) {
		return DiscoveredDevice{}, false
	}
	parts := strings.SplitN(s[len(discoveryAnnouncePrefix):], "|", 4)
	if len(parts) < 4 {
		return DiscoveredDevice{}, false
	}
	port, err := strconv.Atoi(parts[1])
	if err != nil || port <= 0 || port > 65535 {
		return DiscoveredDevice{}, false
	}
	return DiscoveredDevice{
		IP:          senderIP,
		Port:        port,
		DeviceIDHex: strings.ToLower(strings.TrimSpace(parts[0])),
		PairingOpen: parts[2] == "1",
		Name:        strings.TrimSpace(parts[3]),
	}, true
}

// DiscoverWifiDevices broadcasts and multicasts YKDROID_DISCOVER_V1 probes across all
// active non-VPN IPv4 LAN interfaces and collects responding ykDroid phones.
func DiscoverWifiDevices(timeout time.Duration) []DiscoveredDevice {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil
	}
	defer conn.Close()

	targets := collectDiscoveryTargets()
	probe := []byte(discoveryProbePayload)
	sendAll := func() {
		for _, dst := range targets {
			_, _ = conn.WriteToUDP(probe, dst)
		}
	}

	sendAll()
	secondProbe := time.After(300 * time.Millisecond)
	deadline := time.Now().Add(timeout)
	_ = conn.SetReadDeadline(deadline)

	found := make(map[string]DiscoveredDevice)
	buf := make([]byte, 512)
	for time.Now().Before(deadline) {
		select {
		case <-secondProbe:
			sendAll()
			secondProbe = nil
		default:
		}
		_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			break
		}
		if dev, ok := ParseDiscoveryAnnounce(string(buf[:n]), addr.IP.String()); ok {
			found[dev.DeviceIDHex+"@"+dev.Addr()] = dev
		}
	}

	out := make([]DiscoveredDevice, 0, len(found))
	for _, dev := range found {
		out = append(out, dev)
	}
	return out
}

func collectDiscoveryTargets() []*net.UDPAddr {
	seen := make(map[string]bool)
	var targets []*net.UDPAddr
	add := func(ip net.IP) {
		if ip == nil {
			return
		}
		ip4 := ip.To4()
		if ip4 == nil {
			return
		}
		key := ip4.String()
		if seen[key] {
			return
		}
		seen[key] = true
		targets = append(targets, &net.UDPAddr{IP: ip4, Port: discoveryUDPPort})
	}

	add(net.ParseIP(discoveryMulticastGroup))
	add(net.IPv4bcast)

	ifaces, err := net.Interfaces()
	if err != nil {
		return targets
	}
	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
			continue
		}
		lower := strings.ToLower(iface.Name)
		if strings.Contains(lower, "meta") || strings.Contains(lower, "wintun") ||
			strings.Contains(lower, "tailscale") || strings.Contains(lower, "wireguard") ||
			strings.Contains(lower, "vethernet") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() {
				continue
			}
			// Skip CGNAT/benchmarking VPN ranges (198.18.0.0/15)
			if ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
				continue
			}
			if len(ipNet.Mask) == 4 {
				bcast := make(net.IP, 4)
				for i := 0; i < 4; i++ {
					bcast[i] = ip4[i] | ^ipNet.Mask[i]
				}
				add(bcast)
			}
		}
	}
	return targets
}
