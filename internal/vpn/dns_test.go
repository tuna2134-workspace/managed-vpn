package vpn

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func startMockUpstreamDNS(t *testing.T, answerIP string) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock upstream DNS: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	ip4 := net.ParseIP(answerIP).To4()
	if ip4 == nil {
		t.Fatalf("mock upstream answer IP %q is not IPv4", answerIP)
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, rerr := conn.ReadFrom(buf)
			if rerr != nil {
				return
			}
			query := make([]byte, n)
			copy(query, buf[:n])
			var parser dnsmessage.Parser
			hdr, perr := parser.Start(query)
			if perr != nil {
				continue
			}
			q, perr := parser.Question()
			if perr != nil {
				continue
			}
			var a [4]byte
			copy(a[:], ip4)
			respMsg := dnsmessage.Message{
				Header: dnsmessage.Header{
					ID:                 hdr.ID,
					Response:           true,
					RecursionDesired:   hdr.RecursionDesired,
					RecursionAvailable: true,
					RCode:              dnsmessage.RCodeSuccess,
				},
				Questions: []dnsmessage.Question{q},
				Answers: []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{
						Name:  q.Name,
						Type:  dnsmessage.TypeA,
						Class: dnsmessage.ClassINET,
						TTL:   60,
					},
					Body: &dnsmessage.AResource{A: a},
				}},
			}
			resp, perr := respMsg.Pack()
			if perr != nil {
				continue
			}
			_, _ = conn.WriteTo(resp, addr)
		}
	}()
	return conn.LocalAddr().String()
}

func queryDNSServer(t *testing.T, addr, name string, qtype dnsmessage.Type) dnsmessage.Message {
	t.Helper()
	qname, err := dnsmessage.NewName(name)
	if err != nil {
		t.Fatalf("NewName(%q): %v", name, err)
	}
	query := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               0x1234,
			RecursionDesired: true,
		},
		Questions: []dnsmessage.Question{{
			Name:  qname,
			Type:  qtype,
			Class: dnsmessage.ClassINET,
		}},
	}
	packed, err := query.Pack()
	if err != nil {
		t.Fatalf("pack query: %v", err)
	}
	conn, err := net.DialTimeout("udp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial DNS server %s: %v", addr, err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	if _, err := conn.Write(packed); err != nil {
		t.Fatalf("write query: %v", err)
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read DNS response for %s: %v", name, err)
	}
	var resp dnsmessage.Message
	if err := resp.Unpack(buf[:n]); err != nil {
		t.Fatalf("unpack DNS response for %s: %v", name, err)
	}
	return resp
}

func dnsAnswerIPs(msg dnsmessage.Message) []string {
	var out []string
	for _, ans := range msg.Answers {
		switch body := ans.Body.(type) {
		case *dnsmessage.AResource:
			out = append(out, net.IP(body.A[:]).String())
		case *dnsmessage.AAAAResource:
			out = append(out, net.IP(body.AAAA[:]).String())
		}
	}
	sort.Strings(out)
	return out
}

func TestSanitizeDNSLabelAndNormalizeResolvers(t *testing.T) {
	if got := SanitizeDNSLabel(" My_Node!! "); got != "my-node" {
		t.Fatalf("SanitizeDNSLabel = %q, want %q", got, "my-node")
	}
	if got := SanitizeDNSLabel("--"); got != "" {
		t.Fatalf("SanitizeDNSLabel(--) = %q, want empty", got)
	}
	long := strings.Repeat("A", 100)
	if got := SanitizeDNSLabel(long); len(got) != 63 || got != strings.Repeat("a", 63) {
		t.Fatalf("SanitizeDNSLabel long = %q (len %d), want 63 lowercase a's", got, len(got))
	}

	got, err := NormalizeDNSResolvers([]string{
		"1.1.1.1",
		" 8.8.8.8:53 ",
		"",
		"1.1.1.1:53",
		"2001:4860:4860::8888",
		"2001:4860:4860::8888",
	})
	if err != nil {
		t.Fatalf("NormalizeDNSResolvers: %v", err)
	}
	want := []string{"1.1.1.1:53", "8.8.8.8:53", "[2001:4860:4860::8888]:53"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("NormalizeDNSResolvers = %#v, want %#v", got, want)
	}

	for _, bad := range []string{"not-an-ip", "1.1.1.1:0", "1.1.1.1:70000", "1.1.1.1:abc"} {
		if _, err := NormalizeDNSResolvers([]string{bad}); err == nil {
			t.Fatalf("NormalizeDNSResolvers(%q) succeeded, want error", bad)
		}
	}

	ifaces := CollectInterfaceIPs()
	if ifaces == nil {
		t.Fatal("CollectInterfaceIPs returned nil map")
	}
	for name, ips := range ifaces {
		for _, raw := range ips {
			ip := net.ParseIP(raw)
			if ip == nil {
				t.Fatalf("interface %s has invalid IP %q", name, raw)
			}
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
				t.Fatalf("interface %s includes unusable IP %q", name, raw)
			}
		}
	}
}

func TestDNSResolverForwardLookups(t *testing.T) {
	records := []DNSNodeRecord{
		{
			NodeID: "node-1",
			Name:   "node1",
			MeshIP: "100.64.1.10",
			InterfaceIPs: map[string][]string{
				"wg0":    {"100.64.1.10"},
				"eth0":   {"192.168.1.10", "2001:db8::10"},
				"enp0s3": {"10.0.0.10"},
			},
		},
		{
			NodeID: "node-2",
			Name:   "v4only",
			MeshIP: "100.64.1.11",
			InterfaceIPs: map[string][]string{
				"eth0": {"192.168.1.11"},
			},
		},
	}
	resolver, err := NewDNSResolver("127.0.0.1:0", "default.mesh", records, nil)
	if err != nil {
		t.Fatalf("NewDNSResolver: %v", err)
	}
	defer resolver.Close()
	addr := resolver.Addr().String()

	cases := []struct {
		name  string
		qtype dnsmessage.Type
		want  []string
	}{
		{"node1.default.mesh.", dnsmessage.TypeA, []string{"100.64.1.10"}},
		{"node1.default.mesh.", dnsmessage.TypeAAAA, nil},
		{"NODE1.DEFAULT.MESH.", dnsmessage.TypeA, []string{"100.64.1.10"}},
		{"node1.", dnsmessage.TypeA, []string{"100.64.1.10"}},
		{"node1.", dnsmessage.TypeAAAA, nil},
		{"eth0.node1.default.mesh.", dnsmessage.TypeA, []string{"192.168.1.10"}},
		{"eth0.node1.default.mesh.", dnsmessage.TypeAAAA, []string{"2001:db8::10"}},
		{"eth0.node1.", dnsmessage.TypeA, []string{"192.168.1.10"}},
		{"eth0.node1.", dnsmessage.TypeAAAA, []string{"2001:db8::10"}},
		{"enp0s3.node1.default.mesh.", dnsmessage.TypeA, []string{"10.0.0.10"}},
		{"enp0s3.node1.", dnsmessage.TypeA, []string{"10.0.0.10"}},
		{"wg0.node1.default.mesh.", dnsmessage.TypeA, []string{"100.64.1.10"}},
		{"wg0.node1.", dnsmessage.TypeA, []string{"100.64.1.10"}},
		{"enp0s3.node1.", dnsmessage.TypeAAAA, nil},
		{"v4only.default.mesh.", dnsmessage.TypeA, []string{"100.64.1.11"}},
		{"v4only.default.mesh.", dnsmessage.TypeAAAA, nil},
	}
	for _, tc := range cases {
		resp := queryDNSServer(t, addr, tc.name, tc.qtype)
		if resp.RCode != dnsmessage.RCodeSuccess {
			t.Fatalf("%s %s: RCode = %v, want NOERROR", tc.name, tc.qtype, resp.RCode)
		}
		if !resp.Authoritative {
			t.Fatalf("%s %s: Authoritative = false, want true", tc.name, tc.qtype)
		}
		if !resp.RecursionAvailable {
			t.Fatalf("%s %s: RecursionAvailable = false, want true", tc.name, tc.qtype)
		}
		if got := dnsAnswerIPs(resp); !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("%s %s: answers = %v, want %v", tc.name, tc.qtype, got, tc.want)
		}
		for _, ans := range resp.Answers {
			if ans.Header.TTL != 30 {
				t.Fatalf("%s %s: TTL = %d, want 30", tc.name, tc.qtype, ans.Header.TTL)
			}
		}
	}

	// Unknown name inside the managed domain is NXDOMAIN.
	resp := queryDNSServer(t, addr, "missing.default.mesh.", dnsmessage.TypeA)
	if resp.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("missing.default.mesh. RCode = %v, want NXDOMAIN", resp.RCode)
	}
	if len(resp.Answers) != 0 {
		t.Fatalf("NXDOMAIN returned %d answers, want 0", len(resp.Answers))
	}
}

func TestDNSResolverUpstreamForwardingFailoverAndRefused(t *testing.T) {
	upstreamAddr := startMockUpstreamDNS(t, "93.184.216.34")

	t.Run("forward", func(t *testing.T) {
		resolver, err := NewDNSResolver("127.0.0.1:0", "default.mesh", nil, []string{upstreamAddr})
		if err != nil {
			t.Fatalf("NewDNSResolver: %v", err)
		}
		defer resolver.Close()
		resp := queryDNSServer(t, resolver.Addr().String(), "example.com.", dnsmessage.TypeA)
		if resp.RCode != dnsmessage.RCodeSuccess {
			t.Fatalf("RCode = %v, want NOERROR", resp.RCode)
		}
		if got, want := dnsAnswerIPs(resp), []string{"93.184.216.34"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("answers = %v, want %v", got, want)
		}
	})

	t.Run("failover", func(t *testing.T) {
		dead, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("reserve dead upstream: %v", err)
		}
		deadAddr := dead.LocalAddr().String()
		_ = dead.Close()

		resolver, err := NewDNSResolver("127.0.0.1:0", "default.mesh", nil, []string{deadAddr, upstreamAddr})
		if err != nil {
			t.Fatalf("NewDNSResolver: %v", err)
		}
		defer resolver.Close()
		resp := queryDNSServer(t, resolver.Addr().String(), "example.net.", dnsmessage.TypeA)
		if resp.RCode != dnsmessage.RCodeSuccess {
			t.Fatalf("RCode = %v, want NOERROR", resp.RCode)
		}
		if got, want := dnsAnswerIPs(resp), []string{"93.184.216.34"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("answers = %v, want %v", got, want)
		}
	})

	t.Run("refused-without-upstreams", func(t *testing.T) {
		resolver, err := NewDNSResolver("127.0.0.1:0", "default.mesh", nil, nil)
		if err != nil {
			t.Fatalf("NewDNSResolver: %v", err)
		}
		defer resolver.Close()
		resp := queryDNSServer(t, resolver.Addr().String(), "example.org.", dnsmessage.TypeA)
		if resp.RCode != dnsmessage.RCodeRefused {
			t.Fatalf("RCode = %v, want REFUSED", resp.RCode)
		}
	})
}

func TestDNSResolverDynamicUpdate(t *testing.T) {
	upstreamAddr := startMockUpstreamDNS(t, "93.184.216.34")
	resolver, err := NewDNSResolver("127.0.0.1:0", "old.mesh", []DNSNodeRecord{{
		NodeID: "node-1",
		Name:   "node1",
		MeshIP: "100.64.1.10",
	}}, nil)
	if err != nil {
		t.Fatalf("NewDNSResolver: %v", err)
	}
	defer resolver.Close()
	addr := resolver.Addr().String()

	resp := queryDNSServer(t, addr, "node1.old.mesh.", dnsmessage.TypeA)
	if got, want := dnsAnswerIPs(resp), []string{"100.64.1.10"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("before update answers = %v, want %v", got, want)
	}

	// Update domain, records, and upstreams live.
	resolver.Update("new.mesh", []DNSNodeRecord{{
		NodeID: "node-2",
		Name:   "node2",
		MeshIP: "100.64.1.20",
	}}, []string{upstreamAddr})

	resp = queryDNSServer(t, addr, "node2.new.mesh.", dnsmessage.TypeA)
	if got, want := dnsAnswerIPs(resp), []string{"100.64.1.20"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("after record update answers = %v, want %v", got, want)
	}
	resp = queryDNSServer(t, addr, "node2.", dnsmessage.TypeA)
	if got, want := dnsAnswerIPs(resp), []string{"100.64.1.20"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("after short-name update answers = %v, want %v", got, want)
	}
	resp = queryDNSServer(t, addr, "node1.new.mesh.", dnsmessage.TypeA)
	if resp.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("removed record RCode = %v, want NXDOMAIN", resp.RCode)
	}
	resp = queryDNSServer(t, addr, "example.com.", dnsmessage.TypeA)
	if got, want := dnsAnswerIPs(resp), []string{"93.184.216.34"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("after upstream update answers = %v, want %v", got, want)
	}

	// Clearing upstreams should make external queries REFUSED again.
	resolver.Update("new.mesh", []DNSNodeRecord{{
		NodeID: "node-3",
		Name:   "node3",
		MeshIP: "100.64.1.30",
	}}, nil)
	resp = queryDNSServer(t, addr, "example.com.", dnsmessage.TypeA)
	if resp.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("after clearing upstreams RCode = %v, want REFUSED", resp.RCode)
	}
	resp = queryDNSServer(t, addr, "node3.new.mesh.", dnsmessage.TypeA)
	if got, want := dnsAnswerIPs(resp), []string{"100.64.1.30"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("after second record update answers = %v, want %v", got, want)
	}
}

func TestDaemonDNSDisabledByDefault(t *testing.T) {
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peer := PeerConfig{
		NodeID:    "peer-1",
		Name:      "peer1",
		PublicKey: key.PublicKey().String(),
		MeshIP:    "100.64.1.20",
	}
	records := []DNSNodeRecord{{
		NodeID: "node-self",
		Name:   "node1",
		MeshIP: "100.64.1.2",
	}}

	var (
		srvMu      sync.Mutex
		syncBodies []SyncRequest
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/vpn/register":
			var req RegisterRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(RegisterResponse{
				NodeID:       "node-self",
				NodeToken:    "secret-node-token",
				MeshIP:       "100.64.1.2",
				OrgCIDR:      "100.64.1.0/24",
				DNSDomain:    "default.mesh",
				DNSEnabled:   false,
				DNSResolvers: nil,
				DNSRecords:   records,
				Peers:        []PeerConfig{peer},
			})
		case "/api/v1/vpn/sync":
			var req SyncRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			srvMu.Lock()
			syncBodies = append(syncBodies, req)
			srvMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(SyncResponse{
				NodeID:       "node-self",
				MeshIP:       "100.64.1.2",
				OrgCIDR:      "100.64.1.0/24",
				Authorized:   true,
				DNSDomain:    "default.mesh",
				DNSEnabled:   false,
				DNSResolvers: nil,
				DNSRecords:   records,
				Peers:        []PeerConfig{peer},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	stateDir := t.TempDir()
	links := &mockLinks{}
	wg := &mockWG{}
	cfg := DaemonConfig{
		ServerURL:    server.URL,
		AuthKey:      "preauth-secret",
		Hostname:     "test-node",
		Interface:    "wg-test",
		ListenPort:   51821,
		Endpoint:     "203.0.113.5:51821",
		StateDir:     stateDir,
		SyncInterval: 20 * time.Millisecond,
		DNSEnabled:   false,
	}
	daemon := NewDaemon(cfg, links, wg, NewControlClient(server.URL))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- daemon.Start(ctx) }()

	waitFor(t, 2*time.Second, func() bool {
		applies, _, _ := wg.snapshot()
		srvMu.Lock()
		synced := len(syncBodies) > 0
		srvMu.Unlock()
		return synced && len(applies) > 0 && peerPublicKeys(applies[len(applies)-1].peers)[peer.PublicKey]
	}, "initial sync to apply peer")

	if daemon.dnsResolver != nil {
		t.Fatalf("DNS resolver started even though DNS is disabled")
	}
	if daemon.state == nil {
		t.Fatal("daemon state is nil")
	}
	if daemon.state.DNSEnabled {
		t.Fatal("state.DNSEnabled = true, want false")
	}

	srvMu.Lock()
	var lastSync SyncRequest
	if len(syncBodies) > 0 {
		lastSync = syncBodies[len(syncBodies)-1]
	}
	srvMu.Unlock()
	if got := lastSync.InterfaceIPs["wg-test"]; !containsString(got, "100.64.1.2") {
		t.Fatalf("sync InterfaceIPs[wg-test] = %v, want mesh IP included", got)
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
}

func TestDaemonDNSStartsWhenSyncEnablesIt(t *testing.T) {
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peer := PeerConfig{
		NodeID:    "peer-1",
		Name:      "peer1",
		PublicKey: key.PublicKey().String(),
		MeshIP:    "100.64.1.20",
	}
	records := []DNSNodeRecord{{
		NodeID: "node-self",
		Name:   "node1",
		MeshIP: "100.64.1.2",
	}}
	upstreamAddr := startMockUpstreamDNS(t, "93.184.216.34")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/vpn/register":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(RegisterResponse{
				NodeID:     "node-self",
				NodeToken:  "secret-node-token",
				MeshIP:     "100.64.1.2",
				OrgCIDR:    "100.64.1.0/24",
				DNSDomain:  "default.mesh",
				DNSEnabled: false,
				Peers:      []PeerConfig{peer},
			})
		case "/api/v1/vpn/sync":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(SyncResponse{
				NodeID:       "node-self",
				MeshIP:       "100.64.1.2",
				OrgCIDR:      "100.64.1.0/24",
				Authorized:   true,
				DNSDomain:    "default.mesh",
				DNSEnabled:   true,
				DNSResolvers: []string{upstreamAddr},
				DNSRecords:   records,
				Peers:        []PeerConfig{peer},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	stateDir := t.TempDir()
	links := &mockLinks{}
	wg := &mockWG{}
	cfg := DaemonConfig{
		ServerURL:    server.URL,
		AuthKey:      "preauth-secret",
		Hostname:     "test-node",
		Interface:    "wg-test",
		ListenPort:   51822,
		Endpoint:     "203.0.113.5:51822",
		StateDir:     stateDir,
		SyncInterval: 20 * time.Millisecond,
		DNSAddr:      "127.0.0.1:0",
	}
	daemon := NewDaemon(cfg, links, wg, NewControlClient(server.URL))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- daemon.Start(ctx) }()

	waitFor(t, 2*time.Second, func() bool {
		applies, _, _ := wg.snapshot()
		return len(applies) > 0 && peerPublicKeys(applies[len(applies)-1].peers)[peer.PublicKey]
	}, "sync enabling DNS to apply peer")

	waitFor(t, 2*time.Second, func() bool {
		return daemon.dnsResolverSnapshot() != nil
	}, "DNS resolver to start")
	resolver := daemon.dnsResolverSnapshot()
	if resolver == nil {
		t.Fatal("DNS resolver not started when SyncResponse.DNSEnabled=true")
	}
	resp := queryDNSServer(t, resolver.Addr().String(), "node1.default.mesh.", dnsmessage.TypeA)
	if got, want := dnsAnswerIPs(resp), []string{"100.64.1.2"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("local lookup answers = %v, want %v", got, want)
	}
	resp = queryDNSServer(t, resolver.Addr().String(), "example.com.", dnsmessage.TypeA)
	if got, want := dnsAnswerIPs(resp), []string{"93.184.216.34"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("upstream lookup answers = %v, want %v", got, want)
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
	if daemon.dnsResolverSnapshot() != nil {
		t.Fatal("DNS resolver not stopped during teardown")
	}
	if daemon.state == nil || !daemon.state.DNSEnabled {
		t.Fatal("state.DNSEnabled = false after DNS enabled by sync")
	}
}
