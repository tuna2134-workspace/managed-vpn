package vpn

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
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
	mu         sync.Mutex
	applies    []wgApply
	closed     int
	rxBytes    int64
	txBytes    int64
	statsCalls int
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
