package vpn

import (
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	DefaultDirectTimeout       = 15 * time.Second
	DefaultRetryDirectInterval = 60 * time.Second
	DefaultHandshakeMaxAge     = 3 * time.Minute

	peerModeDirectTrying    = "direct_trying"
	peerModeDirectConnected = "direct_connected"
	peerModeRelayed         = "relayed"
)

type peerPunchState struct {
	mode               string
	firstTried         time.Time
	lastTried          time.Time
	lastDirectRetry    time.Time
	endpointIdx        int
	lastDirectEndpoint string
	relayProxy         string
}

// HolePuncher coordinates UDP hole punching and relay fallback for peers.
type HolePuncher struct {
	ListenPort          int
	DirectTimeout       time.Duration
	RetryDirectInterval time.Duration
	HandshakeMaxAge     time.Duration
	TriggerFn           func(meshIP string, port int)

	mu     sync.Mutex
	states map[string]*peerPunchState
}

// NewHolePuncher creates a HolePuncher with defaults for the given listen port.
func NewHolePuncher(listenPort int) *HolePuncher {
	return &HolePuncher{
		ListenPort:          listenPort,
		DirectTimeout:       DefaultDirectTimeout,
		RetryDirectInterval: DefaultRetryDirectInterval,
		HandshakeMaxAge:     DefaultHandshakeMaxAge,
	}
}

func (h *HolePuncher) ensureDefaultsLocked() {
	if h.DirectTimeout <= 0 {
		h.DirectTimeout = DefaultDirectTimeout
	}
	if h.RetryDirectInterval <= 0 {
		h.RetryDirectInterval = DefaultRetryDirectInterval
	}
	if h.HandshakeMaxAge <= 0 {
		h.HandshakeMaxAge = DefaultHandshakeMaxAge
	}
	if h.ListenPort <= 0 {
		h.ListenPort = DefaultListenPort
	}
	if h.TriggerFn == nil {
		h.TriggerFn = defaultHolePunchTrigger
	}
	if h.states == nil {
		h.states = make(map[string]*peerPunchState)
	}
}

func defaultHolePunchTrigger(meshIP string, port int) {
	meshIP = strings.TrimSpace(meshIP)
	if meshIP == "" || port <= 0 {
		return
	}
	target := net.JoinHostPort(meshIP, strconv.Itoa(port))
	conn, err := net.DialTimeout("udp", target, 200*time.Millisecond)
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
	_, _ = conn.Write([]byte{0})
}

func peerStateKey(peer PeerConfig) string {
	if key := strings.TrimSpace(peer.PublicKey); key != "" {
		return key
	}
	if id := strings.TrimSpace(peer.NodeID); id != "" {
		return id
	}
	return strings.TrimSpace(peer.MeshIP)
}

func peerCandidateEndpoints(peer PeerConfig) []string {
	seen := make(map[string]struct{}, len(peer.LocalEndpoints)+1)
	out := make([]string, 0, len(peer.LocalEndpoints)+1)
	add := func(ep string) {
		ep = strings.TrimSpace(ep)
		if ep == "" {
			return
		}
		if _, ok := seen[ep]; ok {
			return
		}
		seen[ep] = struct{}{}
		out = append(out, ep)
	}
	for _, ep := range peer.LocalEndpoints {
		add(ep)
	}
	add(peer.Endpoint)
	return out
}

func defaultDirectEndpoint(peer PeerConfig, candidates []string) string {
	if ep := strings.TrimSpace(peer.Endpoint); ep != "" {
		return ep
	}
	if len(candidates) > 0 {
		return candidates[0]
	}
	return ""
}

// ReconcilePeers determines the effective endpoint for each peer based on
// WireGuard handshake freshness and NAT traversal state, returning the peers
// to configure on WireGuard and whether any peer is currently relayed.
func (h *HolePuncher) ReconcilePeers(peers []PeerConfig, handshakes map[string]time.Time, nearestHub *HubInfo, relayClient *RelayClient, now time.Time) (effectivePeers []PeerConfig, anyRelayed bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ensureDefaultsLocked()

	active := make(map[string]struct{}, len(peers))
	out := make([]PeerConfig, 0, len(peers))

	for _, peer := range peers {
		key := peerStateKey(peer)
		active[key] = struct{}{}
		st := h.states[key]
		if st == nil {
			st = &peerPunchState{mode: peerModeDirectTrying, firstTried: now}
			h.states[key] = st
		}
		candidates := peerCandidateEndpoints(peer)
		eff := peer

		hs := handshakes[peer.PublicKey]
		fresh := !hs.IsZero() && now.Sub(hs) < h.HandshakeMaxAge
		// Only promote to direct_connected when NOT already in relayed mode:
		// a fresh handshake while relayed means the Hub relay tunnel is healthy,
		// not that direct NAT traversal succeeded.
		if fresh && st.mode != peerModeRelayed {
			if st.mode != peerModeDirectConnected {
				if st.lastDirectEndpoint == "" {
					st.lastDirectEndpoint = defaultDirectEndpoint(peer, candidates)
				}
				st.mode = peerModeDirectConnected
			}
			st.relayProxy = ""
			if st.lastDirectEndpoint != "" {
				eff.Endpoint = st.lastDirectEndpoint
			} else if ep := defaultDirectEndpoint(peer, candidates); ep != "" {
				eff.Endpoint = ep
			}
			out = append(out, eff)
			continue
		}

		// A previously connected direct path lost its fresh handshake; resume
		// hole punching.
		if st.mode == peerModeDirectConnected {
			st.mode = peerModeDirectTrying
			st.firstTried = now
			st.endpointIdx = 0
			st.lastDirectRetry = now
		}

		if st.mode == peerModeRelayed {
			if relayClient == nil || nearestHub == nil {
				st.mode = peerModeDirectTrying
				st.firstTried = now
				st.endpointIdx = 0
				st.lastDirectRetry = now
			} else if now.Sub(st.lastDirectRetry) >= h.RetryDirectInterval {
				// Periodically retry direct hole punching to upgrade from relay.
				st.mode = peerModeDirectTrying
				st.firstTried = now
				st.endpointIdx = 0
				st.lastDirectRetry = now
			} else {
				proxy := st.relayProxy
				if proxy == "" {
					pub, err := wgtypes.ParseKey(strings.TrimSpace(peer.PublicKey))
					if err == nil {
						if addr, perr := relayClient.EnsurePeerProxy(pub); perr == nil {
							proxy = addr
						}
					}
				}
				if proxy == "" {
					st.mode = peerModeDirectTrying
					st.firstTried = now
					st.endpointIdx = 0
					st.lastDirectRetry = now
				} else {
					st.relayProxy = proxy
					eff.Endpoint = proxy
					anyRelayed = true
					out = append(out, eff)
					continue
				}
			}
		}

		if st.mode == peerModeDirectTrying {
			if now.Sub(st.firstTried) >= h.DirectTimeout &&
				nearestHub != nil && relayClient != nil {
				pub, err := wgtypes.ParseKey(strings.TrimSpace(peer.PublicKey))
				if err == nil {
					if addr, perr := relayClient.EnsurePeerProxy(pub); perr == nil && addr != "" {
						st.mode = peerModeRelayed
						st.relayProxy = addr
						st.lastDirectRetry = now
						eff.Endpoint = addr
						anyRelayed = true
						out = append(out, eff)
						continue
					}
				}
			}

			// Cycle through LAN and reflexive candidate endpoints, triggering a
			// WireGuard handshake attempt for each one.
			if len(candidates) > 0 {
				idx := st.endpointIdx % len(candidates)
				chosen := candidates[idx]
				st.endpointIdx = (idx + 1) % len(candidates)
				st.lastDirectEndpoint = chosen
				eff.Endpoint = chosen
			}
			st.lastTried = now
			if meshIP := strings.TrimSpace(peer.MeshIP); meshIP != "" {
				h.TriggerFn(meshIP, h.ListenPort)
			}
			out = append(out, eff)
		}
	}

	for key := range h.states {
		if _, ok := active[key]; !ok {
			delete(h.states, key)
		}
	}
	return out, anyRelayed
}
