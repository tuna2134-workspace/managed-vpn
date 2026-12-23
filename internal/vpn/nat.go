package vpn

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MVPN UDP protocol constants. All control and relay datagrams begin with the
// four-byte ASCII magic "MVPN" followed by a one-byte packet type.
const (
	MVPNMagic       = "MVPN"
	MVPNMagicLen    = 4
	MVPNTypeOffset  = 4
	MVPNHeaderLen   = 5
	MVPNNonceLen    = 8
	MVPNPubKeyLen   = 32
	MVPNAddrLenSize = 1

	PacketTypeProbeRequest  byte = 0x01
	PacketTypeProbeResponse byte = 0x02
	PacketTypeRelayRegister byte = 0x03
	PacketTypeRelayForward  byte = 0x04
)

const (
	defaultProbeTimeout = 2 * time.Second
	probePollInterval   = 100 * time.Millisecond
	hubProbeAttempts    = 3
	hubProbeTimeout     = 500 * time.Millisecond
)

var (
	errInvalidMVPNPacket = errors.New("invalid MVPN packet")
	errProbeTimeout      = errors.New("probe timed out")
)

func hasMVPNMagic(data []byte) bool {
	return len(data) >= MVPNHeaderLen &&
		data[0] == 'M' && data[1] == 'V' && data[2] == 'P' && data[3] == 'N'
}

func mvpnPacketType(data []byte) (byte, bool) {
	if !hasMVPNMagic(data) {
		return 0, false
	}
	return data[MVPNTypeOffset], true
}

// encodeProbeRequest encodes a 0x01 Probe Request packet.
func encodeProbeRequest(nonce [MVPNNonceLen]byte) []byte {
	buf := make([]byte, MVPNHeaderLen+MVPNNonceLen)
	copy(buf[:MVPNMagicLen], MVPNMagic)
	buf[MVPNTypeOffset] = PacketTypeProbeRequest
	copy(buf[MVPNHeaderLen:], nonce[:])
	return buf
}

// decodeProbeRequest decodes a 0x01 Probe Request packet.
func decodeProbeRequest(data []byte) ([MVPNNonceLen]byte, error) {
	var nonce [MVPNNonceLen]byte
	typ, ok := mvpnPacketType(data)
	if !ok || typ != PacketTypeProbeRequest || len(data) != MVPNHeaderLen+MVPNNonceLen {
		return nonce, errInvalidMVPNPacket
	}
	copy(nonce[:], data[MVPNHeaderLen:MVPNHeaderLen+MVPNNonceLen])
	return nonce, nil
}

// encodeProbeResponse encodes a 0x02 Probe Response packet.
func encodeProbeResponse(nonce [MVPNNonceLen]byte, observed string) []byte {
	addrBytes := []byte(observed)
	if len(addrBytes) > 255 {
		addrBytes = addrBytes[:255]
	}
	buf := make([]byte, MVPNHeaderLen+MVPNNonceLen+MVPNAddrLenSize+len(addrBytes))
	copy(buf[:MVPNMagicLen], MVPNMagic)
	buf[MVPNTypeOffset] = PacketTypeProbeResponse
	copy(buf[MVPNHeaderLen:MVPNHeaderLen+MVPNNonceLen], nonce[:])
	buf[MVPNHeaderLen+MVPNNonceLen] = byte(len(addrBytes))
	copy(buf[MVPNHeaderLen+MVPNNonceLen+MVPNAddrLenSize:], addrBytes)
	return buf
}

// decodeProbeResponse decodes a 0x02 Probe Response packet.
func decodeProbeResponse(data []byte) ([MVPNNonceLen]byte, string, error) {
	var nonce [MVPNNonceLen]byte
	typ, ok := mvpnPacketType(data)
	if !ok || typ != PacketTypeProbeResponse {
		return nonce, "", errInvalidMVPNPacket
	}
	base := MVPNHeaderLen + MVPNNonceLen
	if len(data) < base+MVPNAddrLenSize {
		return nonce, "", errInvalidMVPNPacket
	}
	copy(nonce[:], data[MVPNHeaderLen:base])
	addrLen := int(data[base])
	if len(data) != base+MVPNAddrLenSize+addrLen {
		return nonce, "", errInvalidMVPNPacket
	}
	observed := string(data[base+MVPNAddrLenSize:])
	if observed == "" {
		return nonce, "", errInvalidMVPNPacket
	}
	return nonce, observed, nil
}

// encodeRelayRegister encodes a 0x03 Relay Register packet.
func encodeRelayRegister(pubKey [MVPNPubKeyLen]byte) []byte {
	buf := make([]byte, MVPNHeaderLen+MVPNPubKeyLen)
	copy(buf[:MVPNMagicLen], MVPNMagic)
	buf[MVPNTypeOffset] = PacketTypeRelayRegister
	copy(buf[MVPNHeaderLen:], pubKey[:])
	return buf
}

// decodeRelayRegister decodes a 0x03 Relay Register packet.
func decodeRelayRegister(data []byte) ([MVPNPubKeyLen]byte, error) {
	var pubKey [MVPNPubKeyLen]byte
	typ, ok := mvpnPacketType(data)
	if !ok || typ != PacketTypeRelayRegister || len(data) != MVPNHeaderLen+MVPNPubKeyLen {
		return pubKey, errInvalidMVPNPacket
	}
	copy(pubKey[:], data[MVPNHeaderLen:MVPNHeaderLen+MVPNPubKeyLen])
	return pubKey, nil
}

// encodeRelayForward encodes a 0x04 Relay Forward packet.
func encodeRelayForward(peerPubKey [MVPNPubKeyLen]byte, payload []byte) []byte {
	buf := make([]byte, MVPNHeaderLen+MVPNPubKeyLen+len(payload))
	copy(buf[:MVPNMagicLen], MVPNMagic)
	buf[MVPNTypeOffset] = PacketTypeRelayForward
	copy(buf[MVPNHeaderLen:MVPNHeaderLen+MVPNPubKeyLen], peerPubKey[:])
	copy(buf[MVPNHeaderLen+MVPNPubKeyLen:], payload)
	return buf
}

// decodeRelayForward decodes a 0x04 Relay Forward packet. The returned payload
// aliases data.
func decodeRelayForward(data []byte) ([MVPNPubKeyLen]byte, []byte, error) {
	var peerPubKey [MVPNPubKeyLen]byte
	typ, ok := mvpnPacketType(data)
	if !ok || typ != PacketTypeRelayForward || len(data) < MVPNHeaderLen+MVPNPubKeyLen {
		return peerPubKey, nil, errInvalidMVPNPacket
	}
	copy(peerPubKey[:], data[MVPNHeaderLen:MVPNHeaderLen+MVPNPubKeyLen])
	return peerPubKey, data[MVPNHeaderLen+MVPNPubKeyLen:], nil
}

// ProbeEndpoint sends an MVPN Probe Request to targetAddr over conn and waits
// for the matching Probe Response. It returns the observed external UDP
// address and the round-trip time.
func ProbeEndpoint(ctx context.Context, conn net.PacketConn, targetAddr string) (observed string, rtt time.Duration, err error) {
	if conn == nil {
		return "", 0, fmt.Errorf("nil packet connection")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	targetAddr = strings.TrimSpace(targetAddr)
	if targetAddr == "" {
		return "", 0, fmt.Errorf("empty probe target")
	}
	target, err := net.ResolveUDPAddr("udp", targetAddr)
	if err != nil {
		return "", 0, fmt.Errorf("resolve probe target %q: %w", targetAddr, err)
	}
	if err := ctx.Err(); err != nil {
		return "", 0, err
	}

	var nonce [MVPNNonceLen]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", 0, fmt.Errorf("generate probe nonce: %w", err)
	}
	request := encodeProbeRequest(nonce)

	deadline := time.Now().Add(defaultProbeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetWriteDeadline(deadline); err != nil {
		return "", 0, err
	}
	start := time.Now()
	if _, err := conn.WriteTo(request, target); err != nil {
		return "", 0, err
	}

	buf := make([]byte, 2048)
	for {
		if err := ctx.Err(); err != nil {
			return "", 0, err
		}
		if !time.Now().Before(deadline) {
			return "", 0, errProbeTimeout
		}
		readDeadline := time.Now().Add(probePollInterval)
		if deadline.Before(readDeadline) {
			readDeadline = deadline
		}
		if err := conn.SetReadDeadline(readDeadline); err != nil {
			return "", 0, err
		}
		n, _, rerr := conn.ReadFrom(buf)
		if rerr != nil {
			var netErr net.Error
			if errors.As(rerr, &netErr) && netErr.Timeout() {
				if ctx.Err() != nil {
					return "", 0, ctx.Err()
				}
				if !time.Now().Before(deadline) {
					return "", 0, errProbeTimeout
				}
				continue
			}
			return "", 0, rerr
		}
		respNonce, obs, derr := decodeProbeResponse(buf[:n])
		if derr != nil || respNonce != nonce || obs == "" {
			continue
		}
		return obs, time.Since(start), nil
	}
}

// DiscoverReflexiveEndpoint temporarily binds UDP :listenPort (falling back to
// :0 when the port is busy), probes probeAddrs until one responds, and returns
// the observed external ip:port. The socket is closed before returning.
func DiscoverReflexiveEndpoint(ctx context.Context, listenPort int, probeAddrs []string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var conn net.PacketConn
	var err error
	if listenPort > 0 {
		conn, err = net.ListenPacket("udp4", fmt.Sprintf(":%d", listenPort))
	}
	if conn == nil {
		conn, err = net.ListenPacket("udp4", ":0")
		if err != nil {
			return "", fmt.Errorf("bind UDP socket for reflexive discovery: %w", err)
		}
	}
	defer conn.Close()

	var lastErr error
	for _, server := range probeAddrs {
		server = strings.TrimSpace(server)
		if server == "" {
			continue
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		probeCtx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
		observed, _, perr := ProbeEndpoint(probeCtx, conn, server)
		cancel()
		if perr != nil {
			lastErr = perr
			continue
		}
		if strings.TrimSpace(observed) != "" {
			return observed, nil
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no STUN/probe servers configured")
	}
	return "", fmt.Errorf("reflexive endpoint discovery failed: %w", lastErr)
}

// CollectLocalEndpoints enumerates non-loopback IPv4 addresses on up
// interfaces and returns ip:listenPort candidates.
func CollectLocalEndpoints(listenPort int) []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	out := make([]string, 0, 4)
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, aerr := iface.Addrs()
		if aerr != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			default:
				continue
			}
			v4 := ip.To4()
			if v4 == nil || v4.IsLoopback() || v4.IsUnspecified() {
				continue
			}
			ep := net.JoinHostPort(v4.String(), strconv.Itoa(listenPort))
			if _, ok := seen[ep]; ok {
				continue
			}
			seen[ep] = struct{}{}
			out = append(out, ep)
		}
	}
	sort.Strings(out)
	return out
}

// endpointHost extracts the host portion of an endpoint value. It accepts a
// host:port pair, a bare host, or a bare IPv6 address.
func endpointHost(endpoint string) string {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(endpoint); err == nil {
		host = strings.Trim(host, "[]")
		return validateHost(host)
	}
	host := strings.Trim(endpoint, "[]")
	return validateHost(host)
}

func validateHost(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if strings.ContainsAny(host, " \t\r\n/\\") {
		return ""
	}
	if strings.Contains(host, ":") && net.ParseIP(host) == nil {
		return ""
	}
	return host
}

// HubRelayAddr builds the UDP relay address for hub from its endpoint host and
// relay port.
func HubRelayAddr(hub *HubInfo) (string, error) {
	if hub == nil {
		return "", fmt.Errorf("nil hub")
	}
	if hub.RelayPort <= 0 || hub.RelayPort > 65535 {
		return "", fmt.Errorf("invalid relay port %d", hub.RelayPort)
	}
	host := endpointHost(hub.Endpoint)
	if host == "" {
		return "", fmt.Errorf("invalid hub endpoint %q", hub.Endpoint)
	}
	return net.JoinHostPort(host, strconv.Itoa(hub.RelayPort)), nil
}

// MeasureHubLatencies probes each hub's relay endpoint up to three times and
// returns the median RTT in milliseconds keyed by hub node ID. Successful
// measurements are always at least 1ms.
func MeasureHubLatencies(ctx context.Context, hubs []HubInfo) map[string]int64 {
	if ctx == nil {
		ctx = context.Background()
	}
	results := make(map[string]int64)
	var resultsMu sync.Mutex
	var wg sync.WaitGroup

	for _, hub := range hubs {
		if ctx.Err() != nil {
			break
		}
		if strings.TrimSpace(hub.NodeID) == "" {
			continue
		}
		target, err := HubRelayAddr(&hub)
		if err != nil {
			continue
		}
		hub := hub
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := net.ListenPacket("udp", ":0")
			if err != nil {
				return
			}
			defer conn.Close()
			rtts := make([]time.Duration, 0, hubProbeAttempts)
			for i := 0; i < hubProbeAttempts; i++ {
				if ctx.Err() != nil {
					break
				}
				probeCtx, cancel := context.WithTimeout(ctx, hubProbeTimeout)
				_, rtt, perr := ProbeEndpoint(probeCtx, conn, target)
				cancel()
				if perr == nil {
					if rtt <= 0 {
						rtt = time.Nanosecond
					}
					rtts = append(rtts, rtt)
				}
			}
			if len(rtts) == 0 {
				return
			}
			sort.Slice(rtts, func(i, j int) bool { return rtts[i] < rtts[j] })
			mid := len(rtts) / 2
			var median time.Duration
			if len(rtts)%2 == 1 {
				median = rtts[mid]
			} else {
				median = (rtts[mid-1] + rtts[mid]) / 2
			}
			ms := median.Milliseconds()
			if ms < 1 {
				ms = 1
			}
			resultsMu.Lock()
			results[hub.NodeID] = ms
			resultsMu.Unlock()
		}()
	}
	wg.Wait()
	return results
}

// SelectNearestHub returns the hub with the lowest measured latency, or the
// first hub with RelayPort > 0 when no latency was measured.
func SelectNearestHub(hubs []HubInfo, latencies map[string]int64) *HubInfo {
	var best *HubInfo
	var bestLatency int64
	for i := range hubs {
		h := &hubs[i]
		if h.RelayPort <= 0 {
			continue
		}
		lat, ok := latencies[h.NodeID]
		if !ok || lat <= 0 {
			continue
		}
		if best == nil || lat < bestLatency {
			cp := *h
			best = &cp
			bestLatency = lat
		}
	}
	if best != nil {
		return best
	}
	for i := range hubs {
		if hubs[i].RelayPort > 0 {
			cp := hubs[i]
			return &cp
		}
	}
	return nil
}
