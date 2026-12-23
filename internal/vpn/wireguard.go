package vpn

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const defaultPersistentKeepalive = 25 * time.Second

// writeFileAtomic writes data to path with mode 0600 via a temporary file and
// rename so partially written state is never observed.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create directory %q: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file for %q: %w", path, err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return fmt.Errorf("chmod temp file for %q: %w", path, err)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write temp file for %q: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync temp file for %q: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close temp file for %q: %w", path, err)
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("chmod %q: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("replace %q: %w", path, err)
	}
	if err := os.Chmod(path, perm); err != nil {
		return fmt.Errorf("chmod %q: %w", path, err)
	}
	return nil
}

// LoadOrGenerateKey loads a base64-encoded WireGuard private key from path or
// generates a new key and persists it with 0600 permissions.
func LoadOrGenerateKey(path string) (wgtypes.Key, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		raw := strings.TrimSpace(string(data))
		key, parseErr := wgtypes.ParseKey(raw)
		if parseErr != nil {
			return wgtypes.Key{}, fmt.Errorf("parse wireguard key %q: %w", path, parseErr)
		}
		// Ensure the persisted key remains private even if it pre-existed with
		// looser permissions.
		if chmodErr := os.Chmod(path, 0600); chmodErr != nil {
			return wgtypes.Key{}, fmt.Errorf("chmod wireguard key %q: %w", path, chmodErr)
		}
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return wgtypes.Key{}, fmt.Errorf("read wireguard key %q: %w", path, err)
	}

	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return wgtypes.Key{}, fmt.Errorf("generate wireguard key: %w", err)
	}
	if err := writeFileAtomic(path, []byte(key.String()+"\n"), 0600); err != nil {
		return wgtypes.Key{}, err
	}
	return key, nil
}

// WireGuardManager implements WGManager using wgctrl.
type WireGuardManager struct {
	mu     sync.Mutex
	client *wgctrl.Client
}

// NewWireGuardManager returns a WGManager backed by wgctrl. The underlying
// client is opened lazily on first use.
func NewWireGuardManager() *WireGuardManager {
	return &WireGuardManager{}
}

func (m *WireGuardManager) getClient() (*wgctrl.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.client != nil {
		return m.client, nil
	}
	client, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("open wgctrl client: %w", err)
	}
	m.client = client
	return client, nil
}

func parseAllowedIP(raw string) (net.IPNet, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return net.IPNet{}, fmt.Errorf("empty allowed ip")
	}
	if strings.Contains(raw, "/") {
		ip, ipn, err := net.ParseCIDR(raw)
		if err != nil {
			return net.IPNet{}, err
		}
		_ = ip
		return *ipn, nil
	}
	ip := net.ParseIP(raw)
	if ip == nil {
		return net.IPNet{}, fmt.Errorf("invalid ip %q", raw)
	}
	if v4 := ip.To4(); v4 != nil {
		return net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}, nil
	}
	return net.IPNet{IP: ip.To16(), Mask: net.CIDRMask(128, 128)}, nil
}

func hostCIDR(ip string) (string, error) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return "", fmt.Errorf("empty mesh ip")
	}
	if strings.Contains(ip, "/") {
		parsed, ipn, err := net.ParseCIDR(ip)
		if err != nil {
			return "", err
		}
		if v4 := parsed.To4(); v4 != nil {
			return v4.String() + "/32", nil
		}
		_ = ipn
		return parsed.String() + "/128", nil
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return "", fmt.Errorf("invalid mesh ip %q", ip)
	}
	if v4 := parsed.To4(); v4 != nil {
		return v4.String() + "/32", nil
	}
	return parsed.String() + "/128", nil
}

func buildPeerConfigs(peers []PeerConfig) ([]wgtypes.PeerConfig, error) {
	out := make([]wgtypes.PeerConfig, 0, len(peers))
	for _, p := range peers {
		pub, err := wgtypes.ParseKey(strings.TrimSpace(p.PublicKey))
		if err != nil {
			return nil, fmt.Errorf("parse public key for peer %q: %w", p.NodeID, err)
		}
		pc := wgtypes.PeerConfig{
			PublicKey:         pub,
			ReplaceAllowedIPs: true,
		}

		meshCIDR, err := hostCIDR(p.MeshIP)
		if err != nil {
			return nil, fmt.Errorf("parse mesh ip for peer %q: %w", p.NodeID, err)
		}
		meshNet, err := parseAllowedIP(meshCIDR)
		if err != nil {
			return nil, fmt.Errorf("parse mesh ip for peer %q: %w", p.NodeID, err)
		}
		seenAllowed := make(map[string]struct{}, 1+len(p.AllowedIPs))
		addAllowed := func(network net.IPNet) {
			key := normalizeIPNet(&network)
			if _, ok := seenAllowed[key]; ok {
				return
			}
			seenAllowed[key] = struct{}{}
			pc.AllowedIPs = append(pc.AllowedIPs, network)
		}
		addAllowed(meshNet)

		for _, extra := range p.AllowedIPs {
			allowed, err := parseAllowedIP(extra)
			if err != nil {
				return nil, fmt.Errorf("parse allowed ip %q for peer %q: %w", extra, p.NodeID, err)
			}
			addAllowed(allowed)
		}

		if strings.TrimSpace(p.Endpoint) != "" {
			endpoint, err := net.ResolveUDPAddr("udp", strings.TrimSpace(p.Endpoint))
			if err != nil {
				return nil, fmt.Errorf("resolve endpoint %q for peer %q: %w", p.Endpoint, p.NodeID, err)
			}
			pc.Endpoint = endpoint
		}

		keepalive := defaultPersistentKeepalive
		if p.PersistentKeepaliveSec > 0 {
			keepalive = time.Duration(p.PersistentKeepaliveSec) * time.Second
		}
		pc.PersistentKeepaliveInterval = &keepalive

		out = append(out, pc)
	}
	return out, nil
}

// ConfigureDevice applies the private key, listen port, and full peer set to
// the WireGuard interface identified by iface.
func (m *WireGuardManager) ConfigureDevice(iface string, privateKey wgtypes.Key, listenPort int, peers []PeerConfig) error {
	peerConfigs, err := buildPeerConfigs(peers)
	if err != nil {
		return err
	}
	cfg := wgtypes.Config{
		PrivateKey:   &privateKey,
		ListenPort:   &listenPort,
		ReplacePeers: true,
		Peers:        peerConfigs,
	}

	client, err := m.getClient()
	if err != nil {
		return err
	}
	if err := client.ConfigureDevice(iface, cfg); err != nil {
		return fmt.Errorf("configure wireguard device %q: %w", iface, err)
	}
	return nil
}

// DeviceStats returns the aggregate received and transmitted byte counts for
// all peers on the named WireGuard interface.
func (m *WireGuardManager) DeviceStats(iface string) (rxBytes, txBytes int64, err error) {
	client, err := m.getClient()
	if err != nil {
		return 0, 0, err
	}
	dev, err := client.Device(iface)
	if err != nil {
		return 0, 0, fmt.Errorf("get wireguard device %q: %w", iface, err)
	}
	for _, peer := range dev.Peers {
		rxBytes += peer.ReceiveBytes
		txBytes += peer.TransmitBytes
	}
	return rxBytes, txBytes, nil
}

// PeerHandshakes returns the latest handshake time for each configured peer
// keyed by the base64-encoded public key.
func (m *WireGuardManager) PeerHandshakes(iface string) (map[string]time.Time, error) {
	client, err := m.getClient()
	if err != nil {
		return nil, err
	}
	dev, err := client.Device(iface)
	if err != nil {
		return nil, fmt.Errorf("get wireguard device %q: %w", iface, err)
	}
	out := make(map[string]time.Time, len(dev.Peers))
	for _, peer := range dev.Peers {
		out[peer.PublicKey.String()] = peer.LastHandshakeTime
	}
	return out, nil
}

// Close releases the underlying wgctrl client.
func (m *WireGuardManager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.client == nil {
		return nil
	}
	err := m.client.Close()
	m.client = nil
	if err != nil {
		return fmt.Errorf("close wgctrl client: %w", err)
	}
	return nil
}
