package vpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	DefaultInterface    = "wg0"
	DefaultListenPort   = 51820
	DefaultMTU          = 1420
	DefaultSyncInterval = 5 * time.Second
	DefaultStateDir     = "/var/lib/managed-vpn"

	hubLatencyProbeInterval = 30 * time.Second
	hubLatencyProbeTimeout  = 5 * time.Second
)

// DaemonConfig configures a VPN node daemon.
type DaemonConfig struct {
	ServerURL       string
	AuthKey         string
	Hostname        string
	Interface       string
	ListenPort      int
	Endpoint        string
	StateDir        string
	SyncInterval    time.Duration
	MTU             int
	RelayPort       int
	STUNServers     []string
	DirectTimeout   time.Duration
	DNSEnabled      bool
	DNSAddr         string
	DNSResolvers    []string
	ExitEgressIface string
}

// Daemon reconciles the local WireGuard interface and routes with the control
// plane. Its dependencies are interfaces so tests can mock kernel operations.
type Daemon struct {
	Links    LinkManager
	WG       WGManager
	Control  *ControlClient
	ExitNode ExitNodeManager
	Config   DaemonConfig
	Logf     func(format string, args ...any)

	state      *State
	privateKey wgtypes.Key

	forwardingEnabled bool
	exitNodeActive    bool
	exitNodeKey       string
	configured        bool
	hasPeers          bool
	lastPeers         []PeerConfig
	hasRoutes         bool
	lastRoutes        []string

	localEndpoints     []string
	discoveredEndpoint string
	stunServers        []string

	hubLatencies    map[string]int64
	lastHubProbe    time.Time
	lastHubListKey  string
	nearestHub      *HubInfo
	relayServer     *RelayServer
	relayClient     *RelayClient
	relayClientAddr string
	puncher         *HolePuncher
	connectionMode  string
	relayHubID      string
	dnsMu           sync.Mutex
	dnsResolver     *DNSResolver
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
	if cfg.RelayPort <= 0 {
		cfg.RelayPort = cfg.ListenPort + 1
	}
	if cfg.DirectTimeout <= 0 {
		cfg.DirectTimeout = DefaultDirectTimeout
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
	if cfg.STUNServers != nil {
		cfg.STUNServers = append([]string(nil), cfg.STUNServers...)
	}
	if cfg.DNSResolvers != nil {
		cfg.DNSResolvers = append([]string(nil), cfg.DNSResolvers...)
	}
	return cfg
}

func (d *Daemon) effectiveEndpoint() string {
	if ep := strings.TrimSpace(d.Config.Endpoint); ep != "" {
		return ep
	}
	return d.discoveredEndpoint
}

func (d *Daemon) discoverReflexiveEndpoint(ctx context.Context, servers []string) {
	if strings.TrimSpace(d.Config.Endpoint) != "" || d.discoveredEndpoint != "" || len(servers) == 0 {
		return
	}
	discCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ep, err := DiscoverReflexiveEndpoint(discCtx, d.Config.ListenPort, servers)
	if err != nil {
		d.logf("warning: reflexive endpoint discovery failed: %v", err)
		return
	}
	d.discoveredEndpoint = ep
	d.logf("discovered reflexive endpoint %s", ep)
}

func copyLatencies(in map[string]int64) map[string]int64 {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]int64, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func hubsFingerprint(hubs []HubInfo) string {
	if len(hubs) == 0 {
		return ""
	}
	parts := make([]string, 0, len(hubs))
	for _, h := range hubs {
		parts = append(parts, fmt.Sprintf("%s|%s|%s|%d", h.NodeID, h.PublicKey, h.Endpoint, h.RelayPort))
	}
	sort.Strings(parts)
	return strings.Join(parts, ";")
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

// reconcileExitNode enables or disables the Exit Node data plane to match the
// control plane state. Enabling is idempotent and only re-applies nftables
// rules when the interface or organization CIDR parameters change.
func (d *Daemon) reconcileExitNode(isExitNode bool, orgCIDR string) {
	if !isExitNode {
		if !d.exitNodeActive {
			return
		}
		if d.ExitNode != nil {
			if err := d.ExitNode.DisableExitNode(); err != nil {
				d.logf("warning: failed to disable exit node: %v", err)
			}
		}
		d.exitNodeActive = false
		d.exitNodeKey = ""
		return
	}

	d.ensureIPForwarding(true)
	wgIface := d.Config.Interface
	egressIface := d.Config.ExitEgressIface
	key := wgIface + "\x00" + egressIface + "\x00" + orgCIDR
	if d.exitNodeActive && d.exitNodeKey == key {
		return
	}
	if d.ExitNode == nil {
		d.logf("warning: exit node manager is not configured")
		return
	}
	if err := d.ExitNode.EnableExitNode(wgIface, egressIface, orgCIDR); err != nil {
		d.logf("warning: failed to enable exit node: %v", err)
		return
	}
	d.exitNodeActive = true
	d.exitNodeKey = key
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
	d.localEndpoints = CollectLocalEndpoints(cfg.ListenPort)
	d.stunServers = append([]string(nil), cfg.STUNServers...)
	d.puncher = &HolePuncher{
		ListenPort:    cfg.ListenPort,
		DirectTimeout: cfg.DirectTimeout,
	}
	d.connectionMode = "direct"
	d.discoverReflexiveEndpoint(ctx, d.stunServers)

	state, err := LoadState(cfg.StateDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("load state: %w", err)
		}
		state = nil
	}

	var registerPeers []PeerConfig
	var registerResp *RegisterResponse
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
			AuthKey:        cfg.AuthKey,
			PublicKey:      key.PublicKey().String(),
			Hostname:       hostname,
			ListenPort:     cfg.ListenPort,
			Endpoint:       d.effectiveEndpoint(),
			LocalEndpoints: append([]string(nil), d.localEndpoints...),
			InterfaceIPs:   CollectInterfaceIPs(),
			RelayPort:      cfg.RelayPort,
			HubLatencies:   copyLatencies(d.hubLatencies),
			ConnectionMode: d.connectionMode,
			RelayHubID:     d.relayHubID,
		}
		resp, rerr := d.Control.Register(ctx, req)
		if rerr != nil {
			return fmt.Errorf("register node: %w", rerr)
		}
		if resp.NodeID == "" || resp.NodeToken == "" || resp.MeshIP == "" {
			return fmt.Errorf("registration response missing node id, token, or mesh ip")
		}
		if len(cfg.STUNServers) == 0 && len(resp.STUNServers) > 0 {
			d.stunServers = append([]string(nil), resp.STUNServers...)
			d.discoverReflexiveEndpoint(ctx, d.stunServers)
		}
		state = &State{
			NodeID:       resp.NodeID,
			NodeToken:    resp.NodeToken,
			MeshIP:       resp.MeshIP,
			OrgCIDR:      resp.OrgCIDR,
			DNSDomain:    resp.DNSDomain,
			DNSEnabled:   resp.DNSEnabled,
			DNSResolvers: append([]string(nil), resp.DNSResolvers...),
			TopologyMode: resp.TopologyMode,
			IsHub:        resp.IsHub,
			IsExitNode:   resp.IsExitNode,
			ExitNodeID:   resp.ExitNodeID,
		}
		if err := SaveState(cfg.StateDir, state); err != nil {
			return fmt.Errorf("save state: %w", err)
		}
		registerPeers = resp.Peers
		registerResp = resp
		d.ensureIPForwarding(resp.IsHub)
	}
	d.state = state
	if d.state.IsHub {
		d.connectionMode = "hub"
	}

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

	if registerResp != nil {
		d.reconcileDNS(registerResp.DNSEnabled, registerResp.DNSDomain, registerResp.DNSRecords, registerResp.DNSResolvers)
		d.reconcileExitNode(registerResp.IsExitNode, state.OrgCIDR)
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
		if p.LocalEndpoints != nil {
			out[i].LocalEndpoints = append([]string(nil), p.LocalEndpoints...)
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
	addNormalized := func(normalized string) {
		if _, ok := seen[normalized]; ok {
			return
		}
		seen[normalized] = struct{}{}
	}
	var add func(cidr string)
	add = func(cidr string) {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			return
		}
		_, ipn, err := net.ParseCIDR(cidr)
		if err != nil {
			return
		}
		normalized := (&net.IPNet{IP: ipn.IP.Mask(ipn.Mask), Mask: ipn.Mask}).String()
		if normalized == "0.0.0.0/0" {
			// Preserve the host's default gateway by splitting the default
			// route into two more-specific halves.
			addNormalized("0.0.0.0/1")
			addNormalized("128.0.0.0/1")
			return
		}
		addNormalized(normalized)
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

func (d *Daemon) reconcileRelayServer(isHub bool) error {
	if isHub {
		if d.relayServer != nil {
			return nil
		}
		srv, err := NewRelayServer(d.Config.RelayPort)
		if err != nil {
			return fmt.Errorf("start hub relay server: %w", err)
		}
		d.relayServer = srv
		d.logf("hub relay server listening on UDP :%d", d.Config.RelayPort)
		return nil
	}
	if d.relayServer != nil {
		err := d.relayServer.Close()
		d.relayServer = nil
		d.logf("hub relay server stopped")
		if err != nil {
			return fmt.Errorf("stop hub relay server: %w", err)
		}
	}
	return nil
}

func (d *Daemon) reconcileRelayClient(nearest *HubInfo) error {
	desired := ""
	if nearest != nil {
		if addr, err := HubRelayAddr(nearest); err == nil {
			desired = addr
		}
	}
	if desired == "" {
		if d.relayClient != nil {
			err := d.relayClient.Close()
			d.relayClient = nil
			d.relayClientAddr = ""
			if err != nil {
				return fmt.Errorf("close relay client: %w", err)
			}
		}
		return nil
	}
	if d.relayClient == nil {
		client, err := NewRelayClient(desired, d.privateKey.PublicKey(), d.Config.ListenPort)
		if err != nil {
			return fmt.Errorf("connect relay client to %s: %w", desired, err)
		}
		d.relayClient = client
		d.relayClientAddr = desired
		d.logf("relay client connected to hub %s at %s", nearest.NodeID, desired)
		return nil
	}
	if desired != d.relayClientAddr {
		if err := d.relayClient.SwitchHub(desired); err != nil {
			return fmt.Errorf("switch relay client to %s: %w", desired, err)
		}
		d.relayClientAddr = desired
		d.logf("relay client switched to hub %s at %s", nearest.NodeID, desired)
	}
	return nil
}

// collectInterfaceIPs returns the active interface IPs, always including the
// WireGuard interface mapped to the current mesh IP.
func (d *Daemon) collectInterfaceIPs() map[string][]string {
	ips := CollectInterfaceIPs()
	if ips == nil {
		ips = make(map[string][]string)
	}
	if d.state == nil || strings.TrimSpace(d.state.MeshIP) == "" {
		return ips
	}
	iface := strings.TrimSpace(d.Config.Interface)
	if iface == "" {
		iface = DefaultInterface
	}
	meshIP := strings.TrimSpace(d.state.MeshIP)
	existing := ips[iface]
	found := false
	for _, ip := range existing {
		if ip == meshIP {
			found = true
			break
		}
	}
	if !found {
		existing = append(existing, meshIP)
		sort.Strings(existing)
		ips[iface] = existing
	}
	return ips
}

func (d *Daemon) dnsResolverSnapshot() *DNSResolver {
	d.dnsMu.Lock()
	defer d.dnsMu.Unlock()
	return d.dnsResolver
}

func (d *Daemon) updateDNSState(enabled bool, addr string, resolvers []string) {
	if d.state == nil {
		return
	}
	changed := d.state.DNSEnabled != enabled ||
		d.state.DNSAddr != addr ||
		!stringSlicesEqual(d.state.DNSResolvers, resolvers)
	if !changed {
		return
	}
	d.state.DNSEnabled = enabled
	d.state.DNSAddr = addr
	if resolvers != nil {
		d.state.DNSResolvers = append([]string(nil), resolvers...)
	} else {
		d.state.DNSResolvers = nil
	}
	if err := SaveState(d.Config.StateDir, d.state); err != nil {
		d.logf("warning: failed to save DNS state: %v", err)
	}
}

// reconcileDNS ensures the local DNS resolver is running or stopped to match
// the effective configuration. DNS is strictly opt-in: it runs only when
// enabled via Config.DNSEnabled or the control plane response.
func (d *Daemon) reconcileDNS(dnsEnabled bool, dnsDomain string, records []DNSNodeRecord, controlPlaneResolvers []string) {
	effectiveEnabled := d.Config.DNSEnabled || dnsEnabled
	if !effectiveEnabled {
		d.dnsMu.Lock()
		resolver := d.dnsResolver
		d.dnsResolver = nil
		d.dnsMu.Unlock()
		if resolver != nil {
			if err := resolver.Close(); err != nil {
				d.logf("warning: close DNS resolver: %v", err)
			}
			d.logf("DNS resolver stopped")
		}
		d.updateDNSState(false, "", nil)
		return
	}

	var upstreams []string
	if len(d.Config.DNSResolvers) > 0 {
		upstreams = append([]string(nil), d.Config.DNSResolvers...)
	} else {
		upstreams = append([]string(nil), controlPlaneResolvers...)
	}

	listenAddr := strings.TrimSpace(d.Config.DNSAddr)
	if listenAddr == "" {
		meshIP := ""
		if d.state != nil {
			meshIP = strings.TrimSpace(d.state.MeshIP)
		}
		if meshIP != "" {
			listenAddr = net.JoinHostPort(meshIP, "53")
		} else {
			listenAddr = ":53"
		}
	}

	d.dnsMu.Lock()
	if d.dnsResolver == nil {
		resolver, err := NewDNSResolver(listenAddr, dnsDomain, records, upstreams)
		if err != nil {
			d.dnsMu.Unlock()
			d.logf("warning: failed to start DNS resolver on %s: %v", listenAddr, err)
		} else {
			d.dnsResolver = resolver
			d.dnsMu.Unlock()
			d.logf("DNS resolver listening on %s", resolver.Addr())
		}
	} else {
		d.dnsResolver.Update(dnsDomain, records, upstreams)
		d.dnsMu.Unlock()
	}
	d.updateDNSState(true, listenAddr, upstreams)
}

func (d *Daemon) syncOnce(ctx context.Context) error {
	if d.state == nil {
		return fmt.Errorf("no node state")
	}
	if d.puncher == nil {
		d.puncher = &HolePuncher{
			ListenPort:    d.Config.ListenPort,
			DirectTimeout: d.Config.DirectTimeout,
		}
	}
	if d.connectionMode == "" {
		d.connectionMode = "direct"
	}
	relayPort := 0
	if d.state.IsHub {
		relayPort = d.Config.RelayPort
	}

	rx, tx, statsErr := d.WG.DeviceStats(d.Config.Interface)
	if statsErr != nil {
		rx, tx = 0, 0
		d.logf("device stats failed: %v", statsErr)
	}
	resp, err := d.Control.Sync(ctx, d.state.NodeToken, SyncRequest{
		Endpoint:       d.effectiveEndpoint(),
		ListenPort:     d.Config.ListenPort,
		RxBytes:        rx,
		TxBytes:        tx,
		LocalEndpoints: append([]string(nil), d.localEndpoints...),
		InterfaceIPs:   d.collectInterfaceIPs(),
		RelayPort:      relayPort,
		HubLatencies:   copyLatencies(d.hubLatencies),
		ConnectionMode: d.connectionMode,
		RelayHubID:     d.relayHubID,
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
	if resp.DNSDomain != "" && resp.DNSDomain != d.state.DNSDomain {
		d.state.DNSDomain = resp.DNSDomain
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
	if resp.IsExitNode != d.state.IsExitNode {
		d.state.IsExitNode = resp.IsExitNode
		stateChanged = true
	}
	if resp.ExitNodeID != d.state.ExitNodeID {
		d.state.ExitNodeID = resp.ExitNodeID
		stateChanged = true
	}
	if stateChanged {
		if err := SaveState(d.Config.StateDir, d.state); err != nil {
			return fmt.Errorf("save updated state: %w", err)
		}
	}

	d.reconcileDNS(resp.DNSEnabled, resp.DNSDomain, resp.DNSRecords, resp.DNSResolvers)

	d.ensureIPForwarding(resp.IsHub)
	d.reconcileExitNode(resp.IsExitNode, d.state.OrgCIDR)

	if len(d.Config.STUNServers) == 0 && len(resp.STUNServers) > 0 {
		d.stunServers = append([]string(nil), resp.STUNServers...)
	}

	if err := d.reconcileRelayServer(resp.IsHub); err != nil {
		d.logf("warning: %v", err)
	}

	now := time.Now()
	hubKey := hubsFingerprint(resp.Hubs)
	if len(resp.Hubs) == 0 {
		d.hubLatencies = map[string]int64{}
		d.lastHubListKey = ""
		d.nearestHub = nil
	} else if d.lastHubProbe.IsZero() || hubKey != d.lastHubListKey || now.Sub(d.lastHubProbe) >= hubLatencyProbeInterval {
		probeCtx, cancel := context.WithTimeout(ctx, hubLatencyProbeTimeout)
		latencies := MeasureHubLatencies(probeCtx, resp.Hubs)
		cancel()
		d.hubLatencies = latencies
		d.lastHubProbe = now
		d.lastHubListKey = hubKey
	}
	nearest := SelectNearestHub(resp.Hubs, d.hubLatencies)
	d.nearestHub = nearest
	if err := d.reconcileRelayClient(nearest); err != nil {
		d.logf("warning: %v", err)
	}

	handshakes := map[string]time.Time{}
	if d.WG != nil {
		if hs, herr := d.WG.PeerHandshakes(d.Config.Interface); herr != nil {
			d.logf("peer handshakes failed: %v", herr)
		} else if hs != nil {
			handshakes = hs
		}
	}

	var peers []PeerConfig
	if resp.Authorized {
		peers = resp.Peers
	}
	effectivePeers, anyRelayed := d.puncher.ReconcilePeers(peers, handshakes, nearest, d.relayClient, now)

	if err := d.applySnapshot(effectivePeers, d.state.OrgCIDR, resp.Authorized); err != nil {
		return err
	}

	if resp.IsHub {
		d.connectionMode = "hub"
		d.relayHubID = ""
	} else if anyRelayed && nearest != nil && d.relayClient != nil {
		d.connectionMode = "relayed"
		d.relayHubID = nearest.NodeID
	} else {
		d.connectionMode = "direct"
		d.relayHubID = ""
	}
	return nil
}

func (d *Daemon) teardown() {
	if d.exitNodeActive {
		if d.ExitNode != nil {
			if err := d.ExitNode.DisableExitNode(); err != nil {
				d.logf("warning: failed to disable exit node during teardown: %v", err)
			}
		}
		d.exitNodeActive = false
		d.exitNodeKey = ""
	}
	d.dnsMu.Lock()
	dnsResolver := d.dnsResolver
	d.dnsResolver = nil
	d.dnsMu.Unlock()
	if dnsResolver != nil {
		if err := dnsResolver.Close(); err != nil {
			d.logf("close DNS resolver: %v", err)
		}
	}
	if d.relayClient != nil {
		if err := d.relayClient.Close(); err != nil {
			d.logf("close relay client: %v", err)
		}
		d.relayClient = nil
		d.relayClientAddr = ""
	}
	if d.relayServer != nil {
		if err := d.relayServer.Close(); err != nil {
			d.logf("close relay server: %v", err)
		}
		d.relayServer = nil
	}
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
