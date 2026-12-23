package vpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	relayRegistrationTTL  = 2 * time.Minute
	relayRegisterInterval = 20 * time.Second
	maxRelayRegistrations = 4096
)

var errRelayClientClosed = errors.New("relay client closed")

type relayRegistration struct {
	addr     net.Addr
	lastSeen time.Time
}

// RelayServer is a UDP Probe responder and Hub relay server bound on a UDP
// port. It handles MVPN Probe Request/Response and Relay Register/Forward
// packets, forwarding opaque WireGuard datagrams between registered peers.
type RelayServer struct {
	conn net.PacketConn

	mu            sync.RWMutex
	registrations map[[MVPNPubKeyLen]byte]relayRegistration
	probeDelay    atomic.Int64

	closeOnce sync.Once
	closed    chan struct{}
	wg        sync.WaitGroup
}

// NewRelayServer binds a UDP relay server on :port and starts serving. A zero
// port binds an ephemeral loopback port (useful for tests).
func NewRelayServer(port int) (*RelayServer, error) {
	if port < 0 || port > 65535 {
		return nil, fmt.Errorf("invalid relay port %d", port)
	}
	if port == 0 {
		return NewRelayServerOnAddr("127.0.0.1:0")
	}
	return NewRelayServerOnAddr(fmt.Sprintf(":%d", port))
}

// NewRelayServerOnAddr binds a UDP relay server on listenAddr (for example
// "127.0.0.1:0") and starts serving.
func NewRelayServerOnAddr(listenAddr string) (*RelayServer, error) {
	conn, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen UDP relay %s: %w", listenAddr, err)
	}
	s := &RelayServer{
		conn:          conn,
		registrations: make(map[[MVPNPubKeyLen]byte]relayRegistration),
		closed:        make(chan struct{}),
	}
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

// Addr returns the local UDP address the relay server is bound to.
func (s *RelayServer) Addr() net.Addr {
	return s.conn.LocalAddr()
}

// Port returns the local UDP port the relay server is bound to.
func (s *RelayServer) Port() int {
	if addr, ok := s.conn.LocalAddr().(*net.UDPAddr); ok {
		return addr.Port
	}
	return 0
}

// SetProbeDelay adds an artificial delay before answering Probe Requests. It
// is primarily useful for latency selection tests.
func (s *RelayServer) SetProbeDelay(d time.Duration) {
	if d < 0 {
		d = 0
	}
	s.probeDelay.Store(int64(d))
}

// Close stops the relay server and releases its UDP socket.
func (s *RelayServer) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		close(s.closed)
		closeErr = s.conn.Close()
		s.wg.Wait()
	})
	return closeErr
}

func (s *RelayServer) serve() {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, from, err := s.conn.ReadFrom(buf)
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			// Socket was closed or is no longer usable.
			return
		}
		if n <= 0 {
			continue
		}
		s.handlePacket(buf[:n], from)
	}
}

func (s *RelayServer) handlePacket(pkt []byte, from net.Addr) {
	typ, ok := mvpnPacketType(pkt)
	if !ok {
		return
	}
	switch typ {
	case PacketTypeProbeRequest:
		nonce, err := decodeProbeRequest(pkt)
		if err != nil {
			return
		}
		if delay := time.Duration(s.probeDelay.Load()); delay > 0 {
			time.Sleep(delay)
		}
		resp := encodeProbeResponse(nonce, from.String())
		_, _ = s.conn.WriteTo(resp, from)

	case PacketTypeRelayRegister:
		pubKey, err := decodeRelayRegister(pkt)
		if err != nil {
			return
		}
		now := time.Now()
		s.mu.Lock()
		s.evictExpiredLocked(now)
		if _, exists := s.registrations[pubKey]; exists || len(s.registrations) < maxRelayRegistrations {
			s.registrations[pubKey] = relayRegistration{addr: from, lastSeen: now}
		}
		s.mu.Unlock()

	case PacketTypeRelayForward:
		if len(pkt) < MVPNHeaderLen+MVPNPubKeyLen || len(pkt) > 65507 {
			return
		}
		dstPubKey, payload, err := decodeRelayForward(pkt)
		if err != nil {
			return
		}
		now := time.Now()
		s.mu.Lock()
		s.evictExpiredLocked(now)
		var senderKey [MVPNPubKeyLen]byte
		senderFound := false
		for key, reg := range s.registrations {
			if sameUDPAddr(reg.addr, from) {
				senderKey = key
				senderFound = true
				reg.lastSeen = now
				s.registrations[key] = reg
				break
			}
		}
		if !senderFound {
			s.mu.Unlock()
			return
		}
		dest, destFound := s.registrations[dstPubKey]
		if !destFound {
			s.mu.Unlock()
			return
		}
		destAddr := dest.addr
		s.mu.Unlock()

		forwarded := encodeRelayForward(senderKey, payload)
		_, _ = s.conn.WriteTo(forwarded, destAddr)
	}
}

func (s *RelayServer) evictExpiredLocked(now time.Time) {
	for key, reg := range s.registrations {
		if now.Sub(reg.lastSeen) > relayRegistrationTTL {
			delete(s.registrations, key)
		}
	}
}

func sameUDPAddr(a, b net.Addr) bool {
	if a == nil || b == nil {
		return false
	}
	ua, aok := a.(*net.UDPAddr)
	ub, bok := b.(*net.UDPAddr)
	if aok && bok {
		return ua.Port == ub.Port && ua.IP.Equal(ub.IP)
	}
	return a.String() == b.String()
}

type peerRelayProxy struct {
	pubKey wgtypes.Key
	conn   *net.UDPConn
	addr   string
}

// RelayClient connects to a Hub relay server, registers this node's WireGuard
// public key, and manages local loopback UDP proxies for relayed peers.
type RelayClient struct {
	localPubKey  wgtypes.Key
	wgListenPort int

	conn net.PacketConn

	mu      sync.Mutex
	hubUDP  *net.UDPAddr
	proxies map[wgtypes.Key]*peerRelayProxy
	closed  bool

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewRelayClient creates a RelayClient bound to an ephemeral local UDP socket
// and registers localPubKey with the Hub at hubAddr (host:relayPort).
func NewRelayClient(hubAddr string, localPubKey wgtypes.Key, wgListenPort int) (*RelayClient, error) {
	hubAddr = strings.TrimSpace(hubAddr)
	if hubAddr == "" {
		return nil, fmt.Errorf("empty hub relay address")
	}
	hubUDP, err := net.ResolveUDPAddr("udp", hubAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve hub relay address %q: %w", hubAddr, err)
	}
	conn, err := net.ListenPacket("udp", ":0")
	if err != nil {
		return nil, fmt.Errorf("bind relay client UDP socket: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &RelayClient{
		localPubKey:  localPubKey,
		wgListenPort: wgListenPort,
		conn:         conn,
		hubUDP:       hubUDP,
		proxies:      make(map[wgtypes.Key]*peerRelayProxy),
		ctx:          ctx,
		cancel:       cancel,
	}

	// Register synchronously so subsequent relayed packets are not dropped by
	// the Hub due to registration ordering.
	reg := encodeRelayRegister([MVPNPubKeyLen]byte(localPubKey))
	if _, err := conn.WriteTo(reg, hubUDP); err != nil {
		_ = conn.Close()
		cancel()
		return nil, fmt.Errorf("send relay register to %s: %w", hubAddr, err)
	}

	c.wg.Add(2)
	go c.readLoop()
	go c.registerLoop()
	return c, nil
}

func (c *RelayClient) readLoop() {
	defer c.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, from, err := c.conn.ReadFrom(buf)
		if err != nil {
			select {
			case <-c.ctx.Done():
				return
			default:
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			return
		}
		c.mu.Lock()
		expectedHub := c.hubUDP
		c.mu.Unlock()
		if !sameUDPAddr(from, expectedHub) {
			continue
		}
		pubKeyBytes, payload, derr := decodeRelayForward(buf[:n])
		if derr != nil {
			continue
		}
		c.mu.Lock()
		proxy := c.proxies[wgtypes.Key(pubKeyBytes)]
		listenPort := c.wgListenPort
		c.mu.Unlock()
		if proxy == nil || listenPort <= 0 {
			continue
		}
		dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: listenPort}
		_, _ = proxy.conn.WriteToUDP(payload, dst)
	}
}

func (c *RelayClient) registerLoop() {
	defer c.wg.Done()
	ticker := time.NewTicker(relayRegisterInterval)
	defer ticker.Stop()
	reg := encodeRelayRegister([MVPNPubKeyLen]byte(c.localPubKey))
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			c.mu.Lock()
			if !c.closed && c.hubUDP != nil {
				_, _ = c.conn.WriteTo(reg, c.hubUDP)
			}
			c.mu.Unlock()
		}
	}
}

// EnsurePeerProxy returns a local 127.0.0.1:<port> UDP proxy address for
// peerPubKey, creating the proxy on first use.
func (c *RelayClient) EnsurePeerProxy(peerPubKey wgtypes.Key) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return "", errRelayClientClosed
	}
	if proxy, ok := c.proxies[peerPubKey]; ok {
		return proxy.addr, nil
	}
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return "", fmt.Errorf("bind local relay proxy: %w", err)
	}
	proxy := &peerRelayProxy{
		pubKey: peerPubKey,
		conn:   udpConn,
		addr:   udpConn.LocalAddr().String(),
	}
	c.proxies[peerPubKey] = proxy
	c.wg.Add(1)
	go c.proxyReadLoop(proxy)
	return proxy.addr, nil
}

func (c *RelayClient) proxyReadLoop(proxy *peerRelayProxy) {
	defer c.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, _, err := proxy.conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-c.ctx.Done():
				return
			default:
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			return
		}
		if n <= 0 {
			continue
		}
		packet := encodeRelayForward([MVPNPubKeyLen]byte(proxy.pubKey), buf[:n])
		if err := c.sendToHub(packet); err != nil {
			select {
			case <-c.ctx.Done():
				return
			default:
			}
		}
	}
}

func (c *RelayClient) sendToHub(packet []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return errRelayClientClosed
	}
	if c.hubUDP == nil {
		return fmt.Errorf("no hub relay address")
	}
	_, err := c.conn.WriteTo(packet, c.hubUDP)
	return err
}

// SwitchHub switches the relay destination to hubAddr and immediately sends a
// Relay Register packet to the new Hub.
func (c *RelayClient) SwitchHub(hubAddr string) error {
	hubAddr = strings.TrimSpace(hubAddr)
	if hubAddr == "" {
		return fmt.Errorf("empty hub relay address")
	}
	hubUDP, err := net.ResolveUDPAddr("udp", hubAddr)
	if err != nil {
		return fmt.Errorf("resolve hub relay address %q: %w", hubAddr, err)
	}
	reg := encodeRelayRegister([MVPNPubKeyLen]byte(c.localPubKey))
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return errRelayClientClosed
	}
	c.hubUDP = hubUDP
	if _, err := c.conn.WriteTo(reg, hubUDP); err != nil {
		return fmt.Errorf("send relay register to %s: %w", hubAddr, err)
	}
	return nil
}

// Close stops the relay client, closes all peer proxies, and releases sockets.
func (c *RelayClient) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		c.wg.Wait()
		return nil
	}
	c.closed = true
	c.cancel()
	proxies := make([]*peerRelayProxy, 0, len(c.proxies))
	for _, p := range c.proxies {
		proxies = append(proxies, p)
	}
	c.proxies = make(map[wgtypes.Key]*peerRelayProxy)
	conn := c.conn
	c.mu.Unlock()

	var firstErr error
	if err := conn.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	for _, p := range proxies {
		if err := p.conn.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	c.wg.Wait()
	return firstErr
}
