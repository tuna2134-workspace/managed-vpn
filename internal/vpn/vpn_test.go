package vpn

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type mockLinks struct {
	mu            sync.Mutex
	ensured       []string
	addresses     []string
	mtus          []int
	up            []string
	routes        [][]string
	deleted       []string
	routeHistory  [][]string
	forwarding    int
	forwardingErr error
}

func (m *mockLinks) EnsureWireGuardLink(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensured = append(m.ensured, name)
	return nil
}

func (m *mockLinks) SetAddress(name string, cidr string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addresses = append(m.addresses, name+":"+cidr)
	return nil
}

func (m *mockLinks) SetMTU(name string, mtu int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mtus = append(m.mtus, mtu)
	return nil
}

func (m *mockLinks) SetUp(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.up = append(m.up, name)
	return nil
}

func (m *mockLinks) ReconcileRoutes(name string, cidrs []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := append([]string(nil), cidrs...)
	m.routes = append(m.routes, cp)
	m.routeHistory = append(m.routeHistory, cp)
	return nil
}

func (m *mockLinks) DeleteLink(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deleted = append(m.deleted, name)
	return nil
}

func (m *mockLinks) EnableIPForwarding() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.forwarding++
	return m.forwardingErr
}

func (m *mockLinks) forwardingCalls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.forwarding
}

func (m *mockLinks) snapshot() (addresses []string, mtus []int, routes [][]string, deleted []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	addresses = append([]string(nil), m.addresses...)
	mtus = append([]int(nil), m.mtus...)
	for _, r := range m.routeHistory {
		routes = append(routes, append([]string(nil), r...))
	}
	deleted = append([]string(nil), m.deleted...)
	return
}

type wgApply struct {
	iface      string
	listenPort int
	peers      []PeerConfig
}

type mockWG struct {
	mu             sync.Mutex
	applies        []wgApply
	closed         int
	rxBytes        int64
	txBytes        int64
	statsCalls     int
	peerHandshakes map[string]time.Time
}

func (m *mockWG) ConfigureDevice(iface string, privateKey wgtypes.Key, listenPort int, peers []PeerConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]PeerConfig, len(peers))
	for i, p := range peers {
		cp[i] = p
		cp[i].AllowedIPs = append([]string(nil), p.AllowedIPs...)
	}
	m.applies = append(m.applies, wgApply{iface: iface, listenPort: listenPort, peers: cp})
	return nil
}

func (m *mockWG) DeviceStats(iface string) (int64, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.statsCalls++
	return m.rxBytes, m.txBytes, nil
}

func (m *mockWG) PeerHandshakes(iface string) (map[string]time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]time.Time, len(m.peerHandshakes))
	for k, v := range m.peerHandshakes {
		out[k] = v
	}
	return out, nil
}

func (m *mockWG) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed++
	return nil
}

func (m *mockWG) snapshot() (applies []wgApply, closed int, statsCalls int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]wgApply(nil), m.applies...), m.closed, m.statsCalls
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", msg)
}

func containsString(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}

func peerPublicKeys(peers []PeerConfig) map[string]bool {
	out := make(map[string]bool, len(peers))
	for _, p := range peers {
		out[p.PublicKey] = true
	}
	return out
}

func TestLoadOrGenerateKeyPermissionsAndPersistence(t *testing.T) {
	dir := t.TempDir()
	path := KeyPath(dir)

	key1, err := LoadOrGenerateKey(path)
	if err != nil {
		t.Fatalf("LoadOrGenerateKey: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat key file: %v", err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("key permissions = %o, want 0600", got)
	}

	key2, err := LoadOrGenerateKey(path)
	if err != nil {
		t.Fatalf("LoadOrGenerateKey second call: %v", err)
	}
	if key1 != key2 {
		t.Fatalf("reloaded key differs from generated key")
	}
}

func TestDaemonRegistrationSyncAndShutdown(t *testing.T) {
	keyA, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	keyB, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peerA := PeerConfig{
		NodeID:                 "node-a",
		Name:                   "alpha",
		PublicKey:              keyA.PublicKey().String(),
		MeshIP:                 "100.64.1.10",
		Endpoint:               "198.51.100.10:51820",
		AllowedIPs:             []string{"10.10.0.0/24"},
		PersistentKeepaliveSec: 25,
	}
	peerB := PeerConfig{
		NodeID:                 "node-b",
		Name:                   "bravo",
		PublicKey:              keyB.PublicKey().String(),
		MeshIP:                 "100.64.1.11",
		Endpoint:               "198.51.100.11:51820",
		AllowedIPs:             []string{"10.20.0.0/24"},
		PersistentKeepaliveSec: 15,
	}

	var (
		srvMu        sync.Mutex
		updatePeers  bool
		registerReq  RegisterRequest
		registerHits int
		syncHits     int
		syncAuth     []string
		syncBodies   []SyncRequest
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/vpn/register":
			if r.Method != http.MethodPost {
				http.Error(w, "method", http.StatusMethodNotAllowed)
				return
			}
			var req RegisterRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			srvMu.Lock()
			registerReq = req
			registerHits++
			srvMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(RegisterResponse{
				NodeID:    "node-self",
				NodeToken: "secret-node-token",
				MeshIP:    "100.64.1.2",
				OrgCIDR:   "100.64.1.0/24",
				DNSDomain: "mesh.example.test",
				Peers:     []PeerConfig{peerA},
			})
		case "/api/v1/vpn/sync":
			if r.Method != http.MethodPost {
				http.Error(w, "method", http.StatusMethodNotAllowed)
				return
			}
			var req SyncRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			srvMu.Lock()
			syncHits++
			syncAuth = append(syncAuth, r.Header.Get("Authorization"))
			syncBodies = append(syncBodies, req)
			peers := []PeerConfig{peerA}
			if updatePeers {
				peers = []PeerConfig{peerA, peerB}
			}
			srvMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(SyncResponse{
				NodeID:     "node-self",
				MeshIP:     "100.64.1.2",
				OrgCIDR:    "100.64.1.0/24",
				Authorized: true,
				Peers:      peers,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	stateDir := t.TempDir()
	links := &mockLinks{}
	wg := &mockWG{rxBytes: 111, txBytes: 222}
	cfg := DaemonConfig{
		ServerURL:    server.URL,
		AuthKey:      "preauth-secret",
		Hostname:     "test-node",
		Interface:    "wg-test",
		ListenPort:   51821,
		Endpoint:     "203.0.113.5:51821",
		StateDir:     stateDir,
		SyncInterval: 20 * time.Millisecond,
	}
	daemon := NewDaemon(cfg, links, wg, NewControlClient(server.URL))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- daemon.Start(ctx)
	}()

	// Initial registration peers must be applied to WireGuard.
	waitFor(t, 2*time.Second, func() bool {
		applies, _, _ := wg.snapshot()
		if len(applies) == 0 {
			return false
		}
		return peerPublicKeys(applies[len(applies)-1].peers)[peerA.PublicKey]
	}, "initial registration peers to be configured")

	srvMu.Lock()
	if registerHits != 1 {
		srvMu.Unlock()
		t.Fatalf("register hits = %d, want 1", registerHits)
	}
	if registerReq.AuthKey != "preauth-secret" || registerReq.Hostname != "test-node" ||
		registerReq.ListenPort != 51821 || registerReq.Endpoint != "203.0.113.5:51821" {
		srvMu.Unlock()
		t.Fatalf("unexpected register request: %+v", registerReq)
	}
	srvMu.Unlock()

	// Key, state, and permissions.
	keyInfo, err := os.Stat(KeyPath(stateDir))
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if keyInfo.Mode().Perm() != 0600 {
		t.Fatalf("key permissions = %o, want 0600", keyInfo.Mode().Perm())
	}
	stateInfo, err := os.Stat(StatePath(stateDir))
	if err != nil {
		t.Fatalf("stat state: %v", err)
	}
	if stateInfo.Mode().Perm() != 0600 {
		t.Fatalf("state permissions = %o, want 0600", stateInfo.Mode().Perm())
	}
	saved, err := LoadState(stateDir)
	if err != nil {
		t.Fatalf("LoadState: %v", err)
	}
	if saved.NodeID != "node-self" || saved.NodeToken != "secret-node-token" ||
		saved.MeshIP != "100.64.1.2" || saved.OrgCIDR != "100.64.1.0/24" {
		t.Fatalf("unexpected saved state: %+v", saved)
	}
	key, err := LoadOrGenerateKey(KeyPath(stateDir))
	if err != nil {
		t.Fatalf("load key: %v", err)
	}
	if registerReq.PublicKey != key.PublicKey().String() {
		t.Fatalf("registered public key %q does not match persisted key", registerReq.PublicKey)
	}

	// Link setup calls.
	addresses, mtus, routeHistory, _ := links.snapshot()
	if len(addresses) == 0 || addresses[0] != "wg-test:100.64.1.2/32" {
		t.Fatalf("unexpected addresses: %v", addresses)
	}
	if len(mtus) == 0 || mtus[0] != 1420 {
		t.Fatalf("unexpected mtus: %v", mtus)
	}
	if len(routeHistory) == 0 {
		t.Fatalf("expected routes to be reconciled")
	}
	initialRoutes := routeHistory[0]
	for _, want := range []string{"100.64.1.0/24", "100.64.1.10/32", "10.10.0.0/24"} {
		if !containsString(initialRoutes, want) {
			t.Fatalf("initial routes %v missing %q", initialRoutes, want)
		}
	}

	// Wait for at least one sync call and verify bearer auth and stats.
	waitFor(t, 2*time.Second, func() bool {
		srvMu.Lock()
		defer srvMu.Unlock()
		return syncHits >= 1
	}, "initial sync call")
	srvMu.Lock()
	if syncAuth[0] != "Bearer secret-node-token" {
		srvMu.Unlock()
		t.Fatalf("sync Authorization = %q", syncAuth[0])
	}
	if syncBodies[0].RxBytes != 111 || syncBodies[0].TxBytes != 222 {
		srvMu.Unlock()
		t.Fatalf("sync stats = %+v, want rx=111 tx=222", syncBodies[0])
	}
	// Give the loop a moment: unchanged peer sets should not cause extra applies.
	appliesBefore, _, _ := wg.snapshot()
	if len(appliesBefore) != 1 {
		srvMu.Unlock()
		t.Fatalf("configure calls before update = %d, want 1", len(appliesBefore))
	}
	updatePeers = true
	srvMu.Unlock()

	// Subsequent sync updates peers.
	waitFor(t, 2*time.Second, func() bool {
		applies, _, _ := wg.snapshot()
		if len(applies) < 2 {
			return false
		}
		keys := peerPublicKeys(applies[len(applies)-1].peers)
		return keys[peerA.PublicKey] && keys[peerB.PublicKey]
	}, "updated peer set to be configured")

	_, _, updatedRoutesHistory, _ := links.snapshot()
	latestRoutes := updatedRoutesHistory[len(updatedRoutesHistory)-1]
	for _, want := range []string{"100.64.1.0/24", "100.64.1.11/32", "10.20.0.0/24"} {
		if !containsString(latestRoutes, want) {
			t.Fatalf("updated routes %v missing %q", latestRoutes, want)
		}
	}

	// Clean shutdown.
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Daemon.Start returned error on cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for daemon shutdown")
	}
	_, closed, _ := wg.snapshot()
	if closed != 1 {
		t.Fatalf("WG.Close calls = %d, want 1", closed)
	}
	_, _, _, deleted := links.snapshot()
	if !reflect.DeepEqual(deleted, []string{"wg-test"}) {
		t.Fatalf("deleted links = %v, want [wg-test]", deleted)
	}
}

func TestDaemonSyncHubEnablesIPForwardingOnce(t *testing.T) {
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peer := PeerConfig{
		NodeID:    "peer-1",
		PublicKey: key.PublicKey().String(),
		MeshIP:    "100.64.1.30",
	}
	stateDir := t.TempDir()
	if err := SaveState(stateDir, &State{
		NodeID:    "node-hub",
		NodeToken: "hub-token",
		MeshIP:    "100.64.1.31",
		OrgCIDR:   "100.64.1.0/24",
	}); err != nil {
		t.Fatal(err)
	}

	var syncHits int
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/vpn/sync":
			mu.Lock()
			syncHits++
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(SyncResponse{
				NodeID:       "node-hub",
				MeshIP:       "100.64.1.31",
				OrgCIDR:      "100.64.1.0/24",
				Authorized:   true,
				TopologyMode: "hub-spoke",
				IsHub:        true,
				Peers:        []PeerConfig{peer},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	links := &mockLinks{}
	wg := &mockWG{}
	cfg := DaemonConfig{
		ServerURL:    server.URL,
		Interface:    "wg0",
		StateDir:     stateDir,
		SyncInterval: 10 * time.Millisecond,
	}
	daemon := NewDaemon(cfg, links, wg, NewControlClient(server.URL))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- daemon.Start(ctx) }()

	waitFor(t, 2*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return syncHits >= 3 && links.forwardingCalls() >= 1
	}, "hub sync to enable forwarding")

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Start returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for shutdown")
	}
	if got := links.forwardingCalls(); got != 1 {
		t.Fatalf("EnableIPForwarding calls = %d, want 1", got)
	}
	saved, err := LoadState(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if saved.TopologyMode != "hub-spoke" || !saved.IsHub {
		t.Fatalf("saved topology state = %q/%v, want hub-spoke/true", saved.TopologyMode, saved.IsHub)
	}
}

func TestDaemonSyncSpokeDoesNotEnableIPForwarding(t *testing.T) {
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peer := PeerConfig{
		NodeID:    "peer-1",
		PublicKey: key.PublicKey().String(),
		MeshIP:    "100.64.1.40",
	}
	stateDir := t.TempDir()
	if err := SaveState(stateDir, &State{
		NodeID:    "node-spoke",
		NodeToken: "spoke-token",
		MeshIP:    "100.64.1.41",
		OrgCIDR:   "100.64.1.0/24",
	}); err != nil {
		t.Fatal(err)
	}

	var syncHits int
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/vpn/sync":
			mu.Lock()
			syncHits++
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(SyncResponse{
				NodeID:       "node-spoke",
				MeshIP:       "100.64.1.41",
				OrgCIDR:      "100.64.1.0/24",
				Authorized:   true,
				TopologyMode: "hub-spoke",
				IsHub:        false,
				Peers:        []PeerConfig{peer},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	links := &mockLinks{}
	wg := &mockWG{}
	cfg := DaemonConfig{
		ServerURL:    server.URL,
		Interface:    "wg0",
		StateDir:     stateDir,
		SyncInterval: 10 * time.Millisecond,
	}
	daemon := NewDaemon(cfg, links, wg, NewControlClient(server.URL))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- daemon.Start(ctx) }()

	waitFor(t, 2*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return syncHits >= 3
	}, "spoke syncs")

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Start returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for shutdown")
	}
	if got := links.forwardingCalls(); got != 0 {
		t.Fatalf("EnableIPForwarding calls = %d, want 0", got)
	}
	saved, err := LoadState(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if saved.TopologyMode != "hub-spoke" || saved.IsHub {
		t.Fatalf("saved topology state = %q/%v, want hub-spoke/false", saved.TopologyMode, saved.IsHub)
	}
}

func TestBuildPeerConfigsDeduplicatesAllowedIPs(t *testing.T) {
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peers := []PeerConfig{{
		NodeID:    "peer-dedup",
		PublicKey: key.PublicKey().String(),
		MeshIP:    "100.64.1.50",
		AllowedIPs: []string{
			"100.64.1.50/32", // same as mesh IP host /32
			"10.10.0.0/24",
			"10.10.0.0/24",   // exact duplicate
			"10.10.0.123/24", // unmasked equivalent of 10.10.0.0/24
			"192.168.5.0/24",
		},
	}}
	configs, err := buildPeerConfigs(peers)
	if err != nil {
		t.Fatalf("buildPeerConfigs: %v", err)
	}
	if len(configs) != 1 {
		t.Fatalf("peer configs = %d, want 1", len(configs))
	}
	got := make([]string, 0, len(configs[0].AllowedIPs))
	for _, ipn := range configs[0].AllowedIPs {
		got = append(got, ipn.String())
	}
	want := []string{"100.64.1.50/32", "10.10.0.0/24", "192.168.5.0/24"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("AllowedIPs = %v, want %v", got, want)
	}
}

func TestDaemonReusesSavedStateWithoutRegistering(t *testing.T) {
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peer := PeerConfig{
		NodeID:    "peer-1",
		PublicKey: key.PublicKey().String(),
		MeshIP:    "100.64.1.20",
	}
	stateDir := t.TempDir()
	if err := SaveState(stateDir, &State{
		NodeID:    "node-saved",
		NodeToken: "saved-token",
		MeshIP:    "100.64.1.21",
		OrgCIDR:   "100.64.1.0/24",
	}); err != nil {
		t.Fatal(err)
	}

	var registerHits, syncHits int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/vpn/register":
			registerHits++
			http.Error(w, "should not register", http.StatusInternalServerError)
		case "/api/v1/vpn/sync":
			syncHits++
			if got := r.Header.Get("Authorization"); got != "Bearer saved-token" {
				http.Error(w, "bad auth", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(SyncResponse{
				NodeID:     "node-saved",
				MeshIP:     "100.64.1.21",
				OrgCIDR:    "100.64.1.0/24",
				Authorized: true,
				Peers:      []PeerConfig{peer},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	links := &mockLinks{}
	wg := &mockWG{}
	cfg := DaemonConfig{
		ServerURL:    server.URL,
		Interface:    "wg0",
		StateDir:     stateDir,
		SyncInterval: 10 * time.Millisecond,
	}
	daemon := NewDaemon(cfg, links, wg, NewControlClient(server.URL))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- daemon.Start(ctx) }()

	waitFor(t, 2*time.Second, func() bool {
		applies, _, _ := wg.snapshot()
		return len(applies) > 0 && peerPublicKeys(applies[len(applies)-1].peers)[peer.PublicKey]
	}, "saved-state sync to apply peer")

	if registerHits != 0 {
		t.Fatalf("register hits = %d, want 0", registerHits)
	}
	if syncHits < 1 {
		t.Fatalf("sync hits = %d, want >= 1", syncHits)
	}
	// Reloaded/generated key must exist.
	info, err := os.Stat(KeyPath(stateDir))
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("key permissions = %o, want 0600", info.Mode().Perm())
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Start returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for shutdown")
	}
	_, closed, _ := wg.snapshot()
	if closed != 1 {
		t.Fatalf("WG.Close calls = %d, want 1", closed)
	}
}

func TestProbeAndReflexiveDiscovery(t *testing.T) {
	srv, err := NewRelayServerOnAddr("127.0.0.1:0")
	if err != nil {
		t.Fatalf("NewRelayServerOnAddr: %v", err)
	}
	defer srv.Close()
	target := fmt.Sprintf("127.0.0.1:%d", srv.Port())

	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	observed, rtt, err := ProbeEndpoint(ctx, conn, target)
	if err != nil {
		t.Fatalf("ProbeEndpoint: %v", err)
	}
	if rtt <= 0 {
		t.Fatalf("RTT = %v, want > 0", rtt)
	}
	host, portStr, err := net.SplitHostPort(observed)
	if err != nil {
		t.Fatalf("split observed %q: %v", observed, err)
	}
	localPort := conn.LocalAddr().(*net.UDPAddr).Port
	if host != "127.0.0.1" || portStr != fmt.Sprintf("%d", localPort) {
		t.Fatalf("observed = %q, want 127.0.0.1:%d", observed, localPort)
	}

	// Pick an ephemeral port, then verify DiscoverReflexiveEndpoint binds it
	// and releases it immediately upon return.
	tmp, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	probePort := tmp.LocalAddr().(*net.UDPAddr).Port
	_ = tmp.Close()

	discCtx, discCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer discCancel()
	discovered, err := DiscoverReflexiveEndpoint(discCtx, probePort, []string{target})
	if err != nil {
		t.Fatalf("DiscoverReflexiveEndpoint: %v", err)
	}
	_, discPortStr, err := net.SplitHostPort(discovered)
	if err != nil {
		t.Fatalf("split discovered %q: %v", discovered, err)
	}
	if discPortStr != fmt.Sprintf("%d", probePort) {
		t.Fatalf("discovered = %q, want port %d", discovered, probePort)
	}
	rebind, err := net.ListenPacket("udp4", fmt.Sprintf(":%d", probePort))
	if err != nil {
		t.Fatalf("discovery socket was not closed: %v", err)
	}
	_ = rebind.Close()

	// A busy requested port falls back to an ephemeral port.
	busy, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	busyPort := busy.LocalAddr().(*net.UDPAddr).Port
	fallbackCtx, fallbackCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer fallbackCancel()
	fallbackObserved, err := DiscoverReflexiveEndpoint(fallbackCtx, busyPort, []string{target})
	if err != nil {
		t.Fatalf("DiscoverReflexiveEndpoint busy fallback: %v", err)
	}
	_, fallbackPortStr, err := net.SplitHostPort(fallbackObserved)
	if err != nil {
		t.Fatalf("split fallback observed %q: %v", fallbackObserved, err)
	}
	if fallbackPortStr == fmt.Sprintf("%d", busyPort) {
		t.Fatalf("busy port was not bypassed: %q", fallbackObserved)
	}
}

func TestMeasureAndSelectNearestHub(t *testing.T) {
	fastSrv, err := NewRelayServerOnAddr("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer fastSrv.Close()
	slowSrv, err := NewRelayServerOnAddr("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer slowSrv.Close()
	slowSrv.SetProbeDelay(40 * time.Millisecond)

	slowHub := HubInfo{
		NodeID:    "hub-slow",
		Name:      "slow",
		Endpoint:  "127.0.0.1:51820",
		RelayPort: slowSrv.Port(),
	}
	fastHub := HubInfo{
		NodeID:    "hub-fast",
		Name:      "fast",
		Endpoint:  "127.0.0.1:51820",
		RelayPort: fastSrv.Port(),
	}
	hubs := []HubInfo{slowHub, fastHub}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	latencies := MeasureHubLatencies(ctx, hubs)
	if len(latencies) != 2 {
		t.Fatalf("latencies = %v, want both hubs measured", latencies)
	}
	if latencies[fastHub.NodeID] < 1 || latencies[slowHub.NodeID] < 1 {
		t.Fatalf("latencies must be >= 1ms: %v", latencies)
	}
	if latencies[slowHub.NodeID] <= latencies[fastHub.NodeID] {
		t.Fatalf("slow latency %d should exceed fast latency %d", latencies[slowHub.NodeID], latencies[fastHub.NodeID])
	}

	nearest := SelectNearestHub(hubs, latencies)
	if nearest == nil || nearest.NodeID != fastHub.NodeID {
		t.Fatalf("nearest = %+v, want %s", nearest, fastHub.NodeID)
	}

	// Fallback to the first hub with RelayPort > 0 when no latency is known.
	fallback := SelectNearestHub([]HubInfo{
		{NodeID: "no-relay", RelayPort: 0},
		slowHub,
		fastHub,
	}, nil)
	if fallback == nil || fallback.NodeID != slowHub.NodeID {
		t.Fatalf("fallback = %+v, want %s", fallback, slowHub.NodeID)
	}
	if got := SelectNearestHub([]HubInfo{{NodeID: "no-relay"}}, nil); got != nil {
		t.Fatalf("SelectNearestHub without relay hub = %+v, want nil", got)
	}
}

func TestRelayServerAndClientEndToEnd(t *testing.T) {
	srv, err := NewRelayServerOnAddr("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	hubAddr := fmt.Sprintf("127.0.0.1:%d", srv.Port())

	keyA, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	keyB, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubA := keyA.PublicKey()
	pubB := keyB.PublicKey()

	wgSockA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer wgSockA.Close()
	wgSockB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer wgSockB.Close()
	listenPortA := wgSockA.LocalAddr().(*net.UDPAddr).Port
	listenPortB := wgSockB.LocalAddr().(*net.UDPAddr).Port

	clientA, err := NewRelayClient(hubAddr, pubA, listenPortA)
	if err != nil {
		t.Fatalf("NewRelayClient A: %v", err)
	}
	defer clientA.Close()
	clientB, err := NewRelayClient(hubAddr, pubB, listenPortB)
	if err != nil {
		t.Fatalf("NewRelayClient B: %v", err)
	}
	defer clientB.Close()

	proxyAForB, err := clientA.EnsurePeerProxy(pubB)
	if err != nil {
		t.Fatalf("EnsurePeerProxy A->B: %v", err)
	}
	proxyBForA, err := clientB.EnsurePeerProxy(pubA)
	if err != nil {
		t.Fatalf("EnsurePeerProxy B->A: %v", err)
	}
	proxyAddrAForB, err := net.ResolveUDPAddr("udp", proxyAForB)
	if err != nil {
		t.Fatal(err)
	}
	proxyAddrBForA, err := net.ResolveUDPAddr("udp", proxyBForA)
	if err != nil {
		t.Fatal(err)
	}

	payloadAB := []byte("wireguard-encrypted-a-to-b")
	if _, err := wgSockA.WriteToUDP(payloadAB, proxyAddrAForB); err != nil {
		t.Fatalf("send A->proxy: %v", err)
	}
	_ = wgSockB.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	n, from, err := wgSockB.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("read B: %v", err)
	}
	if string(buf[:n]) != string(payloadAB) {
		t.Fatalf("B received %q, want %q", buf[:n], payloadAB)
	}
	if from.String() != proxyBForA {
		t.Fatalf("B packet source = %s, want proxy %s", from, proxyBForA)
	}

	payloadBA := []byte("wireguard-encrypted-b-to-a")
	if _, err := wgSockB.WriteToUDP(payloadBA, proxyAddrBForA); err != nil {
		t.Fatalf("send B->proxy: %v", err)
	}
	_ = wgSockA.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err = wgSockA.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("read A: %v", err)
	}
	if string(buf[:n]) != string(payloadBA) {
		t.Fatalf("A received %q, want %q", buf[:n], payloadBA)
	}
	if from.String() != proxyAForB {
		t.Fatalf("A packet source = %s, want proxy %s", from, proxyAForB)
	}

	// Spoofed and malformed relay packets must be ignored safely.
	raw, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: srv.Port()})
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	spoof := encodeRelayForward([MVPNPubKeyLen]byte(pubB), []byte("spoofed"))
	if _, err := raw.Write(spoof); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Write([]byte("MVPN\x04short")); err != nil {
		t.Fatal(err)
	}
	_ = wgSockB.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if n, _, rerr := wgSockB.ReadFromUDP(buf); rerr == nil {
		t.Fatalf("spoofed relay packet reached B: %q", buf[:n])
	}
}

func TestHolePuncherFallbackToNearestHubRelay(t *testing.T) {
	srv, err := NewRelayServerOnAddr("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ownKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peerKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubStr := peerKey.PublicKey().String()
	hub := &HubInfo{
		NodeID:    "hub-nearest",
		Name:      "nearest",
		PublicKey: ownKey.PublicKey().String(),
		Endpoint:  "127.0.0.1:51820",
		RelayPort: srv.Port(),
	}
	hubAddr := fmt.Sprintf("127.0.0.1:%d", srv.Port())
	relayClient, err := NewRelayClient(hubAddr, ownKey.PublicKey(), 51820)
	if err != nil {
		t.Fatalf("NewRelayClient: %v", err)
	}
	defer relayClient.Close()

	var (
		triggerMu sync.Mutex
		triggers  []string
	)
	hp := &HolePuncher{
		ListenPort:          51820,
		DirectTimeout:       10 * time.Second,
		RetryDirectInterval: 60 * time.Second,
		HandshakeMaxAge:     3 * time.Minute,
		TriggerFn: func(meshIP string, port int) {
			triggerMu.Lock()
			triggers = append(triggers, fmt.Sprintf("%s:%d", meshIP, port))
			triggerMu.Unlock()
		},
	}
	triggerCount := func() int {
		triggerMu.Lock()
		defer triggerMu.Unlock()
		return len(triggers)
	}
	lastTrigger := func() string {
		triggerMu.Lock()
		defer triggerMu.Unlock()
		if len(triggers) == 0 {
			return ""
		}
		return triggers[len(triggers)-1]
	}

	peer := PeerConfig{
		NodeID:         "peer-1",
		PublicKey:      pubStr,
		MeshIP:         "100.64.1.10",
		Endpoint:       "203.0.113.10:51820",
		LocalEndpoints: []string{"192.168.1.10:51820"},
	}
	reconcile := func(now time.Time, handshakes map[string]time.Time) (PeerConfig, bool) {
		t.Helper()
		eff, anyRelayed := hp.ReconcilePeers([]PeerConfig{peer}, handshakes, hub, relayClient, now)
		if len(eff) != 1 {
			t.Fatalf("effective peers = %d, want 1", len(eff))
		}
		return eff[0], anyRelayed
	}

	t0 := time.Now()
	ep, relayed := reconcile(t0, nil)
	if relayed {
		t.Fatal("initial peer should not be relayed")
	}
	if ep.Endpoint != "192.168.1.10:51820" {
		t.Fatalf("first candidate endpoint = %q, want LAN endpoint", ep.Endpoint)
	}
	if triggerCount() != 1 || lastTrigger() != "100.64.1.10:51820" {
		t.Fatalf("initial triggers = %d (%q)", triggerCount(), lastTrigger())
	}

	ep, relayed = reconcile(t0.Add(time.Second), nil)
	if relayed || ep.Endpoint != "203.0.113.10:51820" {
		t.Fatalf("second candidate = %q relayed=%v, want reflexive endpoint", ep.Endpoint, relayed)
	}
	if triggerCount() != 2 {
		t.Fatalf("trigger count = %d, want 2", triggerCount())
	}

	fallbackNow := t0.Add(10 * time.Second)
	ep, relayed = reconcile(fallbackNow, nil)
	if !relayed {
		t.Fatal("peer should fall back to relay after DirectTimeout")
	}
	if !strings.HasPrefix(ep.Endpoint, "127.0.0.1:") {
		t.Fatalf("relayed endpoint = %q, want local proxy", ep.Endpoint)
	}
	if triggerCount() != 2 {
		t.Fatalf("trigger count after fallback = %d, want 2", triggerCount())
	}
	expectedProxy, err := relayClient.EnsurePeerProxy(peerKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if ep.Endpoint != expectedProxy {
		t.Fatalf("relayed endpoint = %q, want %q", ep.Endpoint, expectedProxy)
	}

	ep, relayed = reconcile(fallbackNow.Add(time.Second), nil)
	if !relayed || ep.Endpoint != expectedProxy {
		t.Fatalf("relayed state did not persist: ep=%q relayed=%v", ep.Endpoint, relayed)
	}

	// A fresh WireGuard handshake established through the Hub relay must keep
	// the peer in relayed mode rather than tearing down the relay endpoint.
	relayedHSNow := fallbackNow.Add(2 * time.Second)
	ep, relayed = reconcile(relayedHSNow, map[string]time.Time{pubStr: relayedHSNow})
	if !relayed || ep.Endpoint != expectedProxy {
		t.Fatalf("relayed peer with fresh relayed handshake dropped relay: ep=%q relayed=%v", ep.Endpoint, relayed)
	}

	// After RetryDirectInterval the peer attempts direct hole punching again.
	retryNow := fallbackNow.Add(60 * time.Second)
	ep, relayed = reconcile(retryNow, nil)
	if relayed {
		t.Fatal("peer should leave relay for direct retry")
	}
	if ep.Endpoint != "192.168.1.10:51820" {
		t.Fatalf("direct retry endpoint = %q, want LAN candidate", ep.Endpoint)
	}
	if triggerCount() != 3 {
		t.Fatalf("trigger count after retry = %d, want 3", triggerCount())
	}

	// A fresh handshake keeps the peer direct across subsequent reconciles.
	hsNow := retryNow.Add(500 * time.Millisecond)
	handshakes := map[string]time.Time{pubStr: hsNow}
	ep, relayed = reconcile(hsNow, handshakes)
	if relayed {
		t.Fatal("peer with fresh handshake must remain direct")
	}
	directEndpoint := ep.Endpoint
	if directEndpoint != "192.168.1.10:51820" {
		t.Fatalf("direct endpoint = %q, want tried candidate", directEndpoint)
	}
	if triggerCount() != 3 {
		t.Fatalf("trigger count with fresh handshake = %d, want 3", triggerCount())
	}
	ep, relayed = reconcile(hsNow.Add(time.Second), handshakes)
	if relayed || ep.Endpoint != directEndpoint {
		t.Fatalf("peer did not stay direct: ep=%q relayed=%v", ep.Endpoint, relayed)
	}
	if triggerCount() != 3 {
		t.Fatalf("trigger count after handshake = %d, want 3", triggerCount())
	}
}
