package vpn

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

func expectedIfname(name string) []byte {
	b := make([]byte, 16)
	copy(b, name)
	return b
}

func TestBuildExitNodeRules(t *testing.T) {
	natRule, forwardRules, err := buildExitNodeRules("wg0", "eth0", "10.20.0.0/16")
	if err != nil {
		t.Fatalf("buildExitNodeRules: %v", err)
	}
	_, orgNet, err := net.ParseCIDR("10.20.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	wantNat := []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: orgNet.Mask, Xor: []byte{0, 0, 0, 0}},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: orgNet.IP.To4()},
		&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: expectedIfname("eth0")},
		&expr.Masq{},
	}
	if !reflect.DeepEqual(natRule, wantNat) {
		t.Fatalf("nat rule = %#v, want %#v", natRule, wantNat)
	}

	wantForward := [][]expr.Any{
		{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: expectedIfname("wg0")},
			&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: expectedIfname("eth0")},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
		{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: expectedIfname("eth0")},
			&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: expectedIfname("wg0")},
			&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            4,
				Mask:           binaryutil.NativeEndian.PutUint32(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED),
				Xor:            []byte{0, 0, 0, 0},
			},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{0, 0, 0, 0}},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	}
	if len(forwardRules) != len(wantForward) {
		t.Fatalf("forward rules = %d, want %d", len(forwardRules), len(wantForward))
	}
	for i := range wantForward {
		if !reflect.DeepEqual(forwardRules[i], wantForward[i]) {
			t.Fatalf("forward rule %d = %#v, want %#v", i, forwardRules[i], wantForward[i])
		}
	}
}

func TestBuildExitNodeRulesRejectsInvalidInputs(t *testing.T) {
	cases := []struct {
		name    string
		wgIface string
		egress  string
		orgCIDR string
	}{
		{name: "empty wg iface", wgIface: "", egress: "eth0", orgCIDR: "10.0.0.0/8"},
		{name: "empty egress iface", wgIface: "wg0", egress: "", orgCIDR: "10.0.0.0/8"},
		{name: "invalid cidr", wgIface: "wg0", egress: "eth0", orgCIDR: "not-a-cidr"},
		{name: "ipv6 cidr", wgIface: "wg0", egress: "eth0", orgCIDR: "fd00::/8"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := buildExitNodeRules(tc.wgIface, tc.egress, tc.orgCIDR); err == nil {
				t.Fatalf("buildExitNodeRules(%q, %q, %q) succeeded, want error", tc.wgIface, tc.egress, tc.orgCIDR)
			}
		})
	}
}

func TestRoutesForExpandsDefaultRoute(t *testing.T) {
	routes := routesFor("100.64.1.0/24", []PeerConfig{{
		MeshIP:     "100.64.1.2",
		AllowedIPs: []string{"0.0.0.0/0"},
	}}, true)
	want := []string{"0.0.0.0/1", "100.64.1.0/24", "100.64.1.2/32", "128.0.0.0/1"}
	if !reflect.DeepEqual(routes, want) {
		t.Fatalf("routesFor = %v, want %v", routes, want)
	}
}

type enableExitNodeCall struct {
	wgIface     string
	egressIface string
	orgCIDR     string
}

type mockExitNodeManager struct {
	mu         sync.Mutex
	enables    []enableExitNodeCall
	disables   int
	enableErr  error
	disableErr error
}

func (m *mockExitNodeManager) EnableExitNode(wgIface, egressIface, orgCIDR string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.enables = append(m.enables, enableExitNodeCall{wgIface, egressIface, orgCIDR})
	return m.enableErr
}

func (m *mockExitNodeManager) DisableExitNode() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.disables++
	return m.disableErr
}

func (m *mockExitNodeManager) counts() (enables []enableExitNodeCall, disables int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	enables = append([]enableExitNodeCall(nil), m.enables...)
	return enables, m.disables
}

func TestDaemonReconcileExitNodeLifecycle(t *testing.T) {
	stateDir := t.TempDir()
	if err := SaveState(stateDir, &State{
		NodeID:    "node-exit",
		NodeToken: "exit-token",
		MeshIP:    "100.64.1.10",
		OrgCIDR:   "100.64.1.0/24",
	}); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	phase := 0 // 0: false, 1: true, 2: false again
	hits := [3]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/vpn/sync" {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		p := phase
		hits[p]++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(SyncResponse{
			NodeID:       "node-exit",
			MeshIP:       "100.64.1.10",
			OrgCIDR:      "100.64.1.0/24",
			Authorized:   true,
			TopologyMode: "hub-spoke",
			IsExitNode:   p == 1,
			Peers:        []PeerConfig{},
		})
	}))
	defer server.Close()

	links := &mockLinks{}
	wg := &mockWG{}
	exitMgr := &mockExitNodeManager{}
	cfg := DaemonConfig{
		ServerURL:       server.URL,
		Interface:       "wg0",
		ExitEgressIface: "eth0",
		StateDir:        stateDir,
		SyncInterval:    10 * time.Millisecond,
	}
	daemon := NewDaemon(cfg, links, wg, NewControlClient(server.URL))
	daemon.ExitNode = exitMgr
	daemon.Logf = t.Logf

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- daemon.Start(ctx) }()

	setPhase := func(p int) {
		mu.Lock()
		phase = p
		mu.Unlock()
	}
	phaseHits := func(p int) int {
		mu.Lock()
		defer mu.Unlock()
		return hits[p]
	}

	waitFor(t, 2*time.Second, func() bool {
		return phaseHits(0) >= 2 && links.forwardingCalls() == 0
	}, "initial non-exit-node syncs")

	setPhase(1)
	waitFor(t, 2*time.Second, func() bool {
		enables, _ := exitMgr.counts()
		return phaseHits(1) >= 4 && len(enables) == 1 && links.forwardingCalls() == 1
	}, "exit node promotion and repeated syncs")
	enables, disables := exitMgr.counts()
	if len(enables) != 1 || disables != 0 {
		t.Fatalf("after promotion enables=%v disables=%d, want 1 enable and 0 disables", enables, disables)
	}
	wantCall := enableExitNodeCall{wgIface: "wg0", egressIface: "eth0", orgCIDR: "100.64.1.0/24"}
	if enables[0] != wantCall {
		t.Fatalf("EnableExitNode call = %#v, want %#v", enables[0], wantCall)
	}

	setPhase(2)
	waitFor(t, 2*time.Second, func() bool {
		_, disables := exitMgr.counts()
		return phaseHits(2) >= 3 && disables == 1
	}, "exit node demotion and repeated syncs")

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Start returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for shutdown")
	}

	enables, disables = exitMgr.counts()
	if len(enables) != 1 || disables != 1 {
		t.Fatalf("final enables=%d disables=%d, want 1 and 1", len(enables), disables)
	}
	if got := links.forwardingCalls(); got != 1 {
		t.Fatalf("EnableIPForwarding calls = %d, want 1", got)
	}
	saved, err := LoadState(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if saved.IsExitNode {
		t.Fatal("saved IsExitNode = true, want false after demotion")
	}
}

func TestDaemonTeardownDisablesActiveExitNode(t *testing.T) {
	stateDir := t.TempDir()
	if err := SaveState(stateDir, &State{
		NodeID:    "node-exit",
		NodeToken: "exit-token",
		MeshIP:    "100.64.1.11",
		OrgCIDR:   "100.64.1.0/24",
	}); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/vpn/sync" {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		hits++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(SyncResponse{
			NodeID:     "node-exit",
			MeshIP:     "100.64.1.11",
			OrgCIDR:    "100.64.1.0/24",
			Authorized: true,
			IsExitNode: true,
			ExitNodeID: "",
			Peers:      []PeerConfig{},
		})
	}))
	defer server.Close()

	links := &mockLinks{}
	wg := &mockWG{}
	exitMgr := &mockExitNodeManager{}
	cfg := DaemonConfig{
		ServerURL:    server.URL,
		Interface:    "wg0",
		StateDir:     stateDir,
		SyncInterval: 10 * time.Millisecond,
	}
	daemon := NewDaemon(cfg, links, wg, NewControlClient(server.URL))
	daemon.ExitNode = exitMgr

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- daemon.Start(ctx) }()

	waitFor(t, 2*time.Second, func() bool {
		mu.Lock()
		h := hits
		mu.Unlock()
		enables, _ := exitMgr.counts()
		return h >= 2 && len(enables) == 1
	}, "exit node activation")

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Start returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for shutdown")
	}

	enables, disables := exitMgr.counts()
	if len(enables) != 1 || disables != 1 {
		t.Fatalf("final enables=%d disables=%d, want 1 and 1", len(enables), disables)
	}
	saved, err := LoadState(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if !saved.IsExitNode {
		t.Fatal("saved IsExitNode = false, want true")
	}
}
