package vpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	DefaultInterface    = "wg0"
	DefaultListenPort   = 51820
	DefaultMTU          = 1420
	DefaultSyncInterval = 5 * time.Second
	DefaultStateDir     = "/var/lib/managed-vpn"
)

// DaemonConfig configures a VPN node daemon.
type DaemonConfig struct {
	ServerURL    string
	AuthKey      string
	Hostname     string
	Interface    string
	ListenPort   int
	Endpoint     string
	StateDir     string
	SyncInterval time.Duration
	MTU          int
}

// Daemon reconciles the local WireGuard interface and routes with the control
// plane. Its dependencies are interfaces so tests can mock kernel operations.
type Daemon struct {
	Links   LinkManager
	WG      WGManager
	Control *ControlClient
	Config  DaemonConfig
	Logf    func(format string, args ...any)

	state      *State
	privateKey wgtypes.Key

	forwardingEnabled bool
	configured        bool
	hasPeers          bool
	lastPeers         []PeerConfig
	hasRoutes         bool
	lastRoutes        []string
}

// NewDaemon creates a Daemon with the given dependencies and config.
func NewDaemon(cfg DaemonConfig, links LinkManager, wg WGManager, control *ControlClient) *Daemon {
	cfg = withDaemonDefaults(cfg)
	return &Daemon{
		Links:   links,
		WG:      wg,
		Control: control,
		Config:  cfg,
	}
}

func withDaemonDefaults(cfg DaemonConfig) DaemonConfig {
	if cfg.Interface == "" {
		cfg.Interface = DefaultInterface
	}
	if cfg.ListenPort <= 0 {
		cfg.ListenPort = DefaultListenPort
	}
	if cfg.MTU <= 0 {
		cfg.MTU = DefaultMTU
	}
	if cfg.StateDir == "" {
		cfg.StateDir = DefaultStateDir
	}
	if cfg.SyncInterval <= 0 {
		cfg.SyncInterval = DefaultSyncInterval
	}
	return cfg
}

func (d *Daemon) logf(format string, args ...any) {
	if d.Logf != nil {
		d.Logf(format, args...)
	}
}

// ensureIPForwarding enables IPv4 forwarding once when the node operates as a
// hub. Failures (for example read-only /proc/sys in containers) are logged and
// non-fatal, since the host may already have forwarding enabled.
func (d *Daemon) ensureIPForwarding(isHub bool) {
	if !isHub || d.forwardingEnabled {
		return
	}
	if err := d.Links.EnableIPForwarding(); err != nil {
		d.logf("warning: failed to enable IPv4 forwarding for hub mode: %v", err)
		return
	}
	d.forwardingEnabled = true
}

// CurrentState returns a copy of the daemon's current persisted state, or nil
// if registration has not completed.
func (d *Daemon) CurrentState() *State {
	if d.state == nil {
		return nil
	}
	cp := *d.state
	return &cp
}

// Start loads or registers node state, brings up the WireGuard interface, and
// runs the reconciliation loop until ctx is cancelled. On cancellation it tears
// down the WireGuard device and link.
func (d *Daemon) Start(ctx context.Context) error {
	cfg := withDaemonDefaults(d.Config)
	d.Config = cfg

	if d.Links == nil || d.WG == nil || d.Control == nil {
		return fmt.Errorf("daemon requires LinkManager, WGManager, and ControlClient")
	}

	key, err := LoadOrGenerateKey(KeyPath(cfg.StateDir))
	if err != nil {
		return fmt.Errorf("load or generate key: %w", err)
	}
	d.privateKey = key

	state, err := LoadState(cfg.StateDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("load state: %w", err)
		}
		state = nil
	}

	var registerPeers []PeerConfig
	if state == nil {
		if strings.TrimSpace(cfg.AuthKey) == "" {
			return fmt.Errorf("auth key is required for initial registration")
		}
		hostname := cfg.Hostname
		if hostname == "" {
			if h, herr := os.Hostname(); herr == nil {
				hostname = h
			}
		}
		req := RegisterRequest{
			AuthKey:    cfg.AuthKey,
			PublicKey:  key.PublicKey().String(),
			Hostname:   hostname,
			ListenPort: cfg.ListenPort,
			Endpoint:   cfg.Endpoint,
		}
		resp, rerr := d.Control.Register(ctx, req)
		if rerr != nil {
			return fmt.Errorf("register node: %w", rerr)
		}
		if resp.NodeID == "" || resp.NodeToken == "" || resp.MeshIP == "" {
			return fmt.Errorf("registration response missing node id, token, or mesh ip")
		}
		state = &State{
			NodeID:       resp.NodeID,
			NodeToken:    resp.NodeToken,
			MeshIP:       resp.MeshIP,
			OrgCIDR:      resp.OrgCIDR,
			DNSDomain:    resp.DNSDomain,
			TopologyMode: resp.TopologyMode,
			IsHub:        resp.IsHub,
		}
		if err := SaveState(cfg.StateDir, state); err != nil {
			return fmt.Errorf("save state: %w", err)
		}
		registerPeers = resp.Peers
		d.ensureIPForwarding(resp.IsHub)
	}
	d.state = state

	meshCIDR, err := hostCIDR(state.MeshIP)
	if err != nil {
		return fmt.Errorf("invalid mesh ip %q: %w", state.MeshIP, err)
	}

	if err := d.Links.EnsureWireGuardLink(cfg.Interface); err != nil {
		return fmt.Errorf("ensure wireguard link: %w", err)
	}
	d.configured = true
	defer d.teardown()

	if err := d.Links.SetAddress(cfg.Interface, meshCIDR); err != nil {
		return fmt.Errorf("set mesh address: %w", err)
	}
	if err := d.Links.SetMTU(cfg.Interface, cfg.MTU); err != nil {
		return fmt.Errorf("set mtu: %w", err)
	}
	if err := d.Links.SetUp(cfg.Interface); err != nil {
		return fmt.Errorf("set link up: %w", err)
	}

	// Apply peers returned by initial registration immediately so connectivity
	// does not have to wait for the first sync tick.
	if registerPeers != nil {
		if err := d.applySnapshot(normalizePeers(registerPeers), state.OrgCIDR, true); err != nil {
			return fmt.Errorf("apply initial registration peers: %w", err)
		}
	}

	// Do an initial sync right away; if the peer set matches what registration
	// returned, applySnapshot is a no-op.
	if err := d.syncOnce(ctx); err != nil {
		d.logf("initial sync failed: %v", err)
	}

	ticker := time.NewTicker(cfg.SyncInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := d.syncOnce(ctx); err != nil {
				if ctx.Err() != nil {
					return nil
				}
				d.logf("sync failed: %v", err)
			}
		}
	}
}

// helper type alias trick to copy a slice cleanly.
type peerSlice []PeerConfig

func (s peerSlice) copyFrom(in []PeerConfig) []PeerConfig {
	if len(in) == 0 {
		return []PeerConfig{}
	}
	out := make([]PeerConfig, len(in))
	for i, p := range in {
		out[i] = p
		if p.AllowedIPs != nil {
			out[i].AllowedIPs = append([]string(nil), p.AllowedIPs...)
		}
	}
	return out
}

func normalizePeers(peers []PeerConfig) []PeerConfig {
	out := peerSlice{}.copyFrom(peers)
	for i := range out {
		sort.Strings(out[i].AllowedIPs)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].NodeID != out[j].NodeID {
			return out[i].NodeID < out[j].NodeID
		}
		return out[i].PublicKey < out[j].PublicKey
	})
	return out
}

func peersEqual(a, b []PeerConfig) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].NodeID != b[i].NodeID ||
			a[i].Name != b[i].Name ||
			a[i].PublicKey != b[i].PublicKey ||
			a[i].MeshIP != b[i].MeshIP ||
			a[i].Endpoint != b[i].Endpoint ||
			a[i].PersistentKeepaliveSec != b[i].PersistentKeepaliveSec {
			return false
		}
		if len(a[i].AllowedIPs) != len(b[i].AllowedIPs) {
			return false
		}
		for j := range a[i].AllowedIPs {
			if a[i].AllowedIPs[j] != b[i].AllowedIPs[j] {
				return false
			}
		}
	}
	return true
}

func routesFor(orgCIDR string, peers []PeerConfig, authorized bool) []string {
	if !authorized {
		return []string{}
	}
	seen := make(map[string]struct{})
	add := func(cidr string) {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			return
		}
		_, ipn, err := net.ParseCIDR(cidr)
		if err != nil {
			return
		}
		normalized := (&net.IPNet{IP: ipn.IP.Mask(ipn.Mask), Mask: ipn.Mask}).String()
		if _, ok := seen[normalized]; ok {
			return
		}
		seen[normalized] = struct{}{}
	}
	add(orgCIDR)
	for _, p := range peers {
		if cidr, err := hostCIDR(p.MeshIP); err == nil {
			add(cidr)
		}
		for _, extra := range p.AllowedIPs {
			add(extra)
		}
	}
	routes := make([]string, 0, len(seen))
	for r := range seen {
		routes = append(routes, r)
	}
	sort.Strings(routes)
	return routes
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// applySnapshot reconciles WireGuard peers and netlink routes, skipping kernel
// calls whose desired state has not changed since the last application.
func (d *Daemon) applySnapshot(peers []PeerConfig, orgCIDR string, authorized bool) error {
	normalizedPeers := normalizePeers(peers)
	if !authorized {
		normalizedPeers = []PeerConfig{}
	}
	routes := routesFor(orgCIDR, normalizedPeers, authorized)
	changed := false

	if !d.hasPeers || !peersEqual(d.lastPeers, normalizedPeers) {
		if err := d.WG.ConfigureDevice(d.Config.Interface, d.privateKey, d.Config.ListenPort, normalizedPeers); err != nil {
			return fmt.Errorf("configure wireguard peers: %w", err)
		}
		d.lastPeers = normalizePeers(normalizedPeers)
		d.hasPeers = true
		changed = true
	}
	if !d.hasRoutes || !stringSlicesEqual(d.lastRoutes, routes) {
		if err := d.Links.ReconcileRoutes(d.Config.Interface, routes); err != nil {
			return fmt.Errorf("reconcile routes: %w", err)
		}
		d.lastRoutes = append([]string(nil), routes...)
		d.hasRoutes = true
		changed = true
	}
	if changed {
		d.logf("reconciled %d peers and %d routes", len(normalizedPeers), len(routes))
	}
	return nil
}

func (d *Daemon) syncOnce(ctx context.Context) error {
	if d.state == nil {
		return fmt.Errorf("no node state")
	}
	rx, tx, statsErr := d.WG.DeviceStats(d.Config.Interface)
	if statsErr != nil {
		rx, tx = 0, 0
		d.logf("device stats failed: %v", statsErr)
	}
	resp, err := d.Control.Sync(ctx, d.state.NodeToken, SyncRequest{
		Endpoint:   d.Config.Endpoint,
		ListenPort: d.Config.ListenPort,
		RxBytes:    rx,
		TxBytes:    tx,
	})
	if err != nil {
		return err
	}

	stateChanged := false
	if resp.MeshIP != "" && resp.MeshIP != d.state.MeshIP {
		meshCIDR, cerr := hostCIDR(resp.MeshIP)
		if cerr != nil {
			return fmt.Errorf("invalid synced mesh ip %q: %w", resp.MeshIP, cerr)
		}
		if err := d.Links.SetAddress(d.Config.Interface, meshCIDR); err != nil {
			return fmt.Errorf("update mesh address: %w", err)
		}
		d.state.MeshIP = resp.MeshIP
		stateChanged = true
	}
	if resp.OrgCIDR != "" && resp.OrgCIDR != d.state.OrgCIDR {
		d.state.OrgCIDR = resp.OrgCIDR
		stateChanged = true
	}
	if resp.TopologyMode != "" && resp.TopologyMode != d.state.TopologyMode {
		d.state.TopologyMode = resp.TopologyMode
		stateChanged = true
	}
	if resp.IsHub != d.state.IsHub {
		d.state.IsHub = resp.IsHub
		stateChanged = true
	}
	if stateChanged {
		if err := SaveState(d.Config.StateDir, d.state); err != nil {
			return fmt.Errorf("save updated state: %w", err)
		}
	}

	d.ensureIPForwarding(resp.IsHub)

	if err := d.applySnapshot(resp.Peers, d.state.OrgCIDR, resp.Authorized); err != nil {
		return err
	}
	return nil
}

func (d *Daemon) teardown() {
	if !d.configured {
		return
	}
	d.configured = false
	if d.WG != nil {
		if err := d.WG.Close(); err != nil {
			d.logf("close wireguard manager: %v", err)
		}
	}
	if d.Links != nil {
		if err := d.Links.DeleteLink(d.Config.Interface); err != nil {
			d.logf("delete link %s: %v", d.Config.Interface, err)
		}
	}
}
