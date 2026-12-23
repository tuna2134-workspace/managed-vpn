package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "managed-vpn-test.db")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return s
}

func mustUser(t *testing.T, s *Store, username string) *User {
	t.Helper()
	u, err := s.CreateUser(context.Background(), username, username+"@example.com", "hash-"+username, false)
	if err != nil {
		t.Fatalf("CreateUser(%s): %v", username, err)
	}
	return u
}

func mustOrg(t *testing.T, s *Store, name, slug, cidr string) *Organization {
	t.Helper()
	o, err := s.CreateOrg(context.Background(), name, slug, cidr, "")
	if err != nil {
		t.Fatalf("CreateOrg(%s): %v", name, err)
	}
	return o
}

func mustNode(t *testing.T, s *Store, orgID, name string) *Node {
	t.Helper()
	n, err := s.RegisterNode(context.Background(), &Node{
		OrgID:     orgID,
		Hostname:  name + ".example.com",
		Name:      name,
		PublicKey: "pub-" + name,
		TokenHash: "tok-" + name,
	})
	if err != nil {
		t.Fatalf("RegisterNode(%s): %v", name, err)
	}
	return n
}

func TestSchemaInitAndPragmas(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	var journalMode string
	if err := s.DB().QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatalf("PRAGMA journal_mode: %v", err)
	}
	if strings.ToLower(journalMode) != "wal" {
		t.Fatalf("journal_mode = %q, want wal", journalMode)
	}

	var busyTimeout int
	if err := s.DB().QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyTimeout); err != nil {
		t.Fatalf("PRAGMA busy_timeout: %v", err)
	}
	if busyTimeout != 5000 {
		t.Fatalf("busy_timeout = %d, want 5000", busyTimeout)
	}

	var foreignKeys int
	if err := s.DB().QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		t.Fatalf("PRAGMA foreign_keys: %v", err)
	}
	if foreignKeys != 1 {
		t.Fatalf("foreign_keys = %d, want 1", foreignKeys)
	}

	rows, err := s.DB().QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		t.Fatalf("query tables: %v", err)
	}
	defer rows.Close()
	tables := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan table: %v", err)
		}
		tables[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows err: %v", err)
	}
	wantTables := []string{
		"users", "sessions", "oidc_providers", "federated_identities",
		"organizations", "org_members", "pre_auth_keys", "nodes", "audit_logs",
	}
	for _, table := range wantTables {
		if !tables[table] {
			t.Errorf("missing table %q", table)
		}
	}

	var version int
	if err := s.DB().QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		t.Fatalf("PRAGMA user_version: %v", err)
	}
	if version != len(migrations) {
		t.Errorf("user_version = %d, want %d", version, len(migrations))
	}

	// foreign_keys=ON must actually reject orphan child rows.
	if _, err := s.CreateSession(ctx, &Session{
		UserID: "does-not-exist", VerifierHash: "v", ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}); err == nil {
		t.Fatal("expected foreign key violation creating session for missing user")
	}
}

func TestInitAdminAndOrgAtomicAndDuplicate(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	const workers = 8
	type result struct {
		user *User
		org  *Organization
		err  error
	}
	results := make(chan result, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			u, o, err := s.InitAdminAndOrg(ctx,
				fmt.Sprintf("admin%d", i), fmt.Sprintf("admin%d@example.com", i),
				fmt.Sprintf("hash%d", i), fmt.Sprintf("Org %d", i))
			results <- result{user: u, org: o, err: err}
		}(i)
	}
	close(start)
	wg.Wait()
	close(results)

	successes := 0
	for r := range results {
		if r.err == nil {
			successes++
			if r.user == nil || r.org == nil {
				t.Fatal("successful init returned nil user or org")
			}
			if !r.user.IsSystemAdmin {
				t.Error("initial user is not system admin")
			}
		} else if !errors.Is(r.err, ErrAlreadyInitialized) {
			t.Errorf("unexpected init error: %v", r.err)
		}
	}
	if successes != 1 {
		t.Fatalf("successful inits = %d, want exactly 1", successes)
	}

	count, err := s.CountUsers(ctx)
	if err != nil {
		t.Fatalf("CountUsers: %v", err)
	}
	if count != 1 {
		t.Fatalf("CountUsers = %d, want 1", count)
	}
	orgs, err := s.ListAllOrgs(ctx)
	if err != nil {
		t.Fatalf("ListAllOrgs: %v", err)
	}
	if len(orgs) != 1 {
		t.Fatalf("orgs = %d, want 1", len(orgs))
	}
	if orgs[0].CIDR != "100.64.1.0/24" {
		t.Errorf("initial org CIDR = %q, want 100.64.1.0/24", orgs[0].CIDR)
	}

	// Sequential retry must also fail.
	if _, _, err := s.InitAdminAndOrg(ctx, "again", "again@example.com", "hash", "Again"); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("repeat init err = %v, want ErrAlreadyInitialized", err)
	}

	user, err := s.GetUserByIdentifier(ctx, "admin0@example.com")
	if errors.Is(err, ErrNotFound) {
		// Whichever admin won, a lookup of its username must work; find it from org owner.
		members, listErr := s.ListMembers(ctx, orgs[0].ID)
		if listErr != nil {
			t.Fatalf("ListMembers: %v", listErr)
		}
		if len(members) != 1 || members[0].Role != "owner" {
			t.Fatalf("unexpected owner membership: %+v", members)
		}
		user, err = s.GetUserByID(ctx, members[0].UserID)
		if err != nil {
			t.Fatalf("GetUserByID(owner): %v", err)
		}
	}
	if user == nil {
		t.Fatal("expected initial user")
	}
	if got, err := s.GetUserByIdentifier(ctx, user.Username); err != nil || got.ID != user.ID {
		t.Fatalf("GetUserByIdentifier(username) = %+v, %v", got, err)
	}
}

func TestOrgCreationAndCIDRAllocation(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	o1 := mustOrg(t, s, "Acme Corp", "acme", "")
	if o1.CIDR != "100.64.1.0/24" {
		t.Errorf("first CIDR = %q, want 100.64.1.0/24", o1.CIDR)
	}
	if o1.DNSDomain != "acme.mesh" {
		t.Errorf("dns_domain = %q, want acme.mesh", o1.DNSDomain)
	}

	// Empty slug is derived from the name.
	o2 := mustOrg(t, s, "Beta Team", "", "")
	if o2.Slug != "beta-team" {
		t.Errorf("derived slug = %q, want beta-team", o2.Slug)
	}
	if o2.CIDR != "100.64.2.0/24" {
		t.Errorf("second CIDR = %q, want 100.64.2.0/24", o2.CIDR)
	}

	o3 := mustOrg(t, s, "Custom", "custom", "10.55.0.7/24")
	if o3.CIDR != "10.55.0.0/24" {
		t.Errorf("normalized CIDR = %q, want 10.55.0.0/24", o3.CIDR)
	}

	o4 := mustOrg(t, s, "Delta", "delta", "")
	if o4.CIDR != "100.64.3.0/24" {
		t.Errorf("third auto CIDR = %q, want 100.64.3.0/24", o4.CIDR)
	}

	// Explicit duplicate slug fails.
	if _, err := s.CreateOrg(ctx, "Dup", "delta", "", ""); err == nil {
		t.Error("expected duplicate slug error")
	}
	// Invalid CIDR fails.
	if _, err := s.CreateOrg(ctx, "Bad CIDR", "bad-cidr", "not-a-cidr", ""); err == nil {
		t.Error("expected invalid CIDR error")
	}

	got, err := s.GetOrgByID(ctx, o1.ID)
	if err != nil {
		t.Fatalf("GetOrgByID: %v", err)
	}
	if got != nil && got.ID != o1.ID {
		t.Errorf("GetOrgByID returned %+v", got)
	}
	bySlug, err := s.GetOrgBySlug(ctx, "acme")
	if err != nil || bySlug.ID != o1.ID {
		t.Fatalf("GetOrgBySlug = %+v, %v", bySlug, err)
	}
	if _, err := s.GetOrgByID(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetOrgByID(missing) err = %v, want ErrNotFound", err)
	}

	all, err := s.ListAllOrgs(ctx)
	if err != nil || len(all) != 4 {
		t.Fatalf("ListAllOrgs = %d, %v; want 4", len(all), err)
	}
}

func TestOrgMembers(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	org := mustOrg(t, s, "Members Org", "members", "")
	u1 := mustUser(t, s, "alice")
	u2 := mustUser(t, s, "bob")

	m, err := s.AddMember(ctx, org.ID, u1.ID, "owner")
	if err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	if m.Role != "owner" || m.Username != "alice" || m.Email != "alice@example.com" {
		t.Errorf("unexpected membership: %+v", m)
	}
	if _, err := s.AddMember(ctx, org.ID, u2.ID, "admin"); err != nil {
		t.Fatalf("AddMember second: %v", err)
	}
	if _, err := s.AddMember(ctx, org.ID, u2.ID, "member"); err == nil {
		t.Error("expected duplicate membership error")
	}
	if _, err := s.AddMember(ctx, org.ID, u2.ID, "superuser"); err == nil {
		t.Error("expected invalid role error")
	}

	got, err := s.GetMembership(ctx, org.ID, u2.ID)
	if err != nil || got.Role != "admin" {
		t.Fatalf("GetMembership = %+v, %v", got, err)
	}
	orgs, err := s.ListUserOrgs(ctx, u1.ID)
	if err != nil || len(orgs) != 1 || orgs[0].ID != org.ID {
		t.Fatalf("ListUserOrgs = %+v, %v", orgs, err)
	}

	if err := s.UpdateMemberRole(ctx, org.ID, u2.ID, "member"); err != nil {
		t.Fatalf("UpdateMemberRole: %v", err)
	}
	got, _ = s.GetMembership(ctx, org.ID, u2.ID)
	if got.Role != "member" {
		t.Errorf("role after update = %q, want member", got.Role)
	}
	if err := s.UpdateMemberRole(ctx, org.ID, "missing", "member"); !errors.Is(err, ErrNotFound) {
		t.Errorf("UpdateMemberRole missing err = %v, want ErrNotFound", err)
	}

	members, err := s.ListMembers(ctx, org.ID)
	if err != nil || len(members) != 2 {
		t.Fatalf("ListMembers = %+v, %v", members, err)
	}
	if err := s.RemoveMember(ctx, org.ID, u2.ID); err != nil {
		t.Fatalf("RemoveMember: %v", err)
	}
	if _, err := s.GetMembership(ctx, org.ID, u2.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetMembership after remove err = %v, want ErrNotFound", err)
	}
	if err := s.RemoveMember(ctx, org.ID, u2.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("second RemoveMember err = %v, want ErrNotFound", err)
	}
}

func TestMeshIPAllocationAndConcurrency(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	org := mustOrg(t, s, "Mesh Org", "mesh", "")

	n1 := mustNode(t, s, org.ID, "node1")
	n2 := mustNode(t, s, org.ID, "node2")
	if n1.MeshIP != "100.64.1.1" {
		t.Errorf("first mesh IP = %q, want 100.64.1.1", n1.MeshIP)
	}
	if n2.MeshIP != "100.64.1.2" {
		t.Errorf("second mesh IP = %q, want 100.64.1.2", n2.MeshIP)
	}
	if !n1.Authorized {
		t.Error("new node should be authorized by default")
	}
	if n1.AllowedIPs == nil || n1.Tags == nil {
		t.Error("new node slices should be non-nil empty slices")
	}
	if n1.ListenPort != 51820 {
		t.Errorf("default listen port = %d, want 51820", n1.ListenPort)
	}

	// Deleting releases the lowest free host address.
	if err := s.DeleteNode(ctx, n1.ID); err != nil {
		t.Fatalf("DeleteNode: %v", err)
	}
	n3 := mustNode(t, s, org.ID, "node3")
	if n3.MeshIP != "100.64.1.1" {
		t.Errorf("reused mesh IP = %q, want 100.64.1.1", n3.MeshIP)
	}

	// /30 has exactly two usable host addresses (.1 and .2).
	smallOrg := mustOrg(t, s, "Small", "small", "10.9.0.0/30")
	a := mustNode(t, s, smallOrg.ID, "small-a")
	b := mustNode(t, s, smallOrg.ID, "small-b")
	if a.MeshIP != "10.9.0.1" || b.MeshIP != "10.9.0.2" {
		t.Errorf("small org IPs = %q, %q; want 10.9.0.1, 10.9.0.2", a.MeshIP, b.MeshIP)
	}
	if _, err := s.RegisterNode(ctx, &Node{
		OrgID: smallOrg.ID, Hostname: "small-c", PublicKey: "pub-c", TokenHash: "tok-c",
	}); !errors.Is(err, ErrNoAvailableMeshIP) {
		t.Fatalf("exhausted /30 err = %v, want ErrNoAvailableMeshIP", err)
	}

	// Concurrent registration must yield unique addresses.
	concOrg := mustOrg(t, s, "Concurrent", "concurrent", "100.64.50.0/24")
	const workers = 16
	type regResult struct {
		node *Node
		err  error
	}
	results := make(chan regResult, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			n, err := s.RegisterNode(ctx, &Node{
				OrgID: concOrg.ID, Hostname: fmt.Sprintf("c%d", i),
				PublicKey: fmt.Sprintf("pub-c%d", i), TokenHash: fmt.Sprintf("tok-c%d", i),
			})
			results <- regResult{node: n, err: err}
		}(i)
	}
	close(start)
	wg.Wait()
	close(results)

	seen := map[string]bool{}
	gotCount := 0
	for r := range results {
		if r.err != nil {
			t.Fatalf("concurrent RegisterNode: %v", r.err)
		}
		gotCount++
		if seen[r.node.MeshIP] {
			t.Errorf("duplicate mesh IP allocated: %s", r.node.MeshIP)
		}
		seen[r.node.MeshIP] = true
		if strings.HasSuffix(r.node.MeshIP, ".0") || strings.HasSuffix(r.node.MeshIP, ".255") {
			t.Errorf("allocated network/broadcast IP: %s", r.node.MeshIP)
		}
		if !strings.HasPrefix(r.node.MeshIP, "100.64.50.") {
			t.Errorf("IP outside org CIDR: %s", r.node.MeshIP)
		}
	}
	if gotCount != workers {
		t.Fatalf("registered %d nodes, want %d", gotCount, workers)
	}
}

func TestPeerIsolationAndSync(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	orgA := mustOrg(t, s, "Org A", "org-a", "")
	orgB := mustOrg(t, s, "Org B", "org-b", "")

	a1 := mustNode(t, s, orgA.ID, "a1")
	a2 := mustNode(t, s, orgA.ID, "a2")
	a3 := mustNode(t, s, orgA.ID, "a3")
	b1 := mustNode(t, s, orgB.ID, "b1")

	// Unauthorize a2.
	a2, err := s.GetNodeByID(ctx, a2.ID)
	if err != nil {
		t.Fatalf("GetNodeByID(a2): %v", err)
	}
	a2.Authorized = false
	a2.Tags = []string{"laptop", "lab"}
	a2.AllowedIPs = []string{"192.168.10.0/24"}
	if err := s.UpdateNode(ctx, a2); err != nil {
		t.Fatalf("UpdateNode: %v", err)
	}
	a2, err = s.GetNodeByID(ctx, a2.ID)
	if err != nil {
		t.Fatalf("GetNodeByID(a2 after update): %v", err)
	}
	if a2.Authorized || len(a2.Tags) != 2 || len(a2.AllowedIPs) != 1 {
		t.Errorf("unexpected updated node: %+v", a2)
	}

	peers, err := s.ListActivePeersForNode(ctx, a1.ID)
	if err != nil {
		t.Fatalf("ListActivePeersForNode: %v", err)
	}
	if len(peers) != 1 || peers[0].ID != a3.ID {
		t.Fatalf("peers = %+v, want only a3", peers)
	}

	// Authorizing a2 adds it to peers.
	a2.Authorized = true
	if err := s.UpdateNode(ctx, a2); err != nil {
		t.Fatalf("UpdateNode authorize: %v", err)
	}
	peers, err = s.ListActivePeersForNode(ctx, a1.ID)
	if err != nil {
		t.Fatalf("ListActivePeersForNode: %v", err)
	}
	if len(peers) != 2 {
		t.Fatalf("peers count = %d, want 2", len(peers))
	}
	for _, p := range peers {
		if p.ID == a1.ID {
			t.Error("peer list must exclude self")
		}
		if p.ID == b1.ID || p.OrgID != orgA.ID {
			t.Errorf("peer leaked from another org: %+v", p)
		}
	}

	// Org B peers are isolated to B.
	peersB, err := s.ListActivePeersForNode(ctx, b1.ID)
	if err != nil {
		t.Fatalf("ListActivePeersForNode(b1): %v", err)
	}
	if len(peersB) != 0 {
		t.Fatalf("org B peers = %+v, want none", peersB)
	}
	if _, err := s.ListActivePeersForNode(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("peers missing node err = %v, want ErrNotFound", err)
	}

	// Sync updates endpoint/listen_port/counters/last_seen_at.
	before := time.Now().Unix()
	if err := s.UpdateNodeSync(ctx, a1.ID, "1.2.3.4:51820", 51821, 1000, 2000); err != nil {
		t.Fatalf("UpdateNodeSync: %v", err)
	}
	updated, err := s.GetNodeByID(ctx, a1.ID)
	if err != nil {
		t.Fatalf("GetNodeByID after sync: %v", err)
	}
	if updated.Endpoint != "1.2.3.4:51820" || updated.ListenPort != 51821 ||
		updated.RxBytes != 1000 || updated.TxBytes != 2000 || updated.LastSeenAt < before {
		t.Errorf("sync fields not persisted: %+v", updated)
	}

	byToken, err := s.GetNodeByTokenHash(ctx, a1.TokenHash)
	if err != nil || byToken.ID != a1.ID {
		t.Fatalf("GetNodeByTokenHash = %+v, %v", byToken, err)
	}
	orgNodes, err := s.ListOrgNodes(ctx, orgA.ID)
	if err != nil || len(orgNodes) != 3 {
		t.Fatalf("ListOrgNodes(orgA) = %d, %v", len(orgNodes), err)
	}
	orgBNodes, err := s.ListOrgNodes(ctx, orgB.ID)
	if err != nil || len(orgBNodes) != 1 {
		t.Fatalf("ListOrgNodes(orgB) = %d, %v", len(orgBNodes), err)
	}
	if err := s.UpdateNodeSync(ctx, "missing", "", 0, 0, 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("UpdateNodeSync missing err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteNode(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("DeleteNode missing err = %v, want ErrNotFound", err)
	}
}

func TestSessionCRUDAndRevocation(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	u1 := mustUser(t, s, "sessionuser1")
	u2 := mustUser(t, s, "sessionuser2")
	now := time.Now().Unix()

	sess1, err := s.CreateSession(ctx, &Session{
		UserID:       u1.ID,
		VerifierHash: "verifier-1",
		IPAddress:    "127.0.0.1",
		UserAgent:    "test-agent",
		ExpiresAt:    now + 3600,
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if sess1.ID == "" {
		t.Fatal("auto-generated session ID is empty")
	}
	if sess1.CreatedAt == 0 || sess1.LastSeenAt == 0 {
		t.Fatalf("timestamps not populated: %+v", sess1)
	}

	got, err := s.GetSessionByID(ctx, sess1.ID)
	if err != nil {
		t.Fatalf("GetSessionByID: %v", err)
	}
	if got.VerifierHash != "verifier-1" || got.Revoked {
		t.Errorf("unexpected session: %+v", got)
	}

	// Touch explicitly.
	if err := s.TouchSession(ctx, sess1.ID, now+120); err != nil {
		t.Fatalf("TouchSession: %v", err)
	}
	got, _ = s.GetSessionByID(ctx, sess1.ID)
	if got.LastSeenAt != now+120 {
		t.Errorf("last_seen_at = %d, want %d", got.LastSeenAt, now+120)
	}

	// Expired session is not active.
	expired, err := s.CreateSession(ctx, &Session{
		UserID: u1.ID, VerifierHash: "verifier-expired", ExpiresAt: now - 10,
	})
	if err != nil {
		t.Fatalf("CreateSession expired: %v", err)
	}
	active, err := s.ListActiveUserSessions(ctx, u1.ID, now)
	if err != nil {
		t.Fatalf("ListActiveUserSessions: %v", err)
	}
	if len(active) != 1 || active[0].ID != sess1.ID {
		t.Fatalf("active sessions = %+v, want only sess1", active)
	}
	_ = expired

	// Revoke specific session.
	if err := s.RevokeSession(ctx, sess1.ID); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	got, _ = s.GetSessionByID(ctx, sess1.ID)
	if !got.Revoked {
		t.Error("session should be revoked")
	}
	if err := s.RevokeSession(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("RevokeSession missing err = %v, want ErrNotFound", err)
	}

	// Create several sessions for user1 plus one for user2.
	mk := func(userID, name string) *Session {
		t.Helper()
		sess, err := s.CreateSession(ctx, &Session{
			UserID: userID, VerifierHash: "verifier-" + name, ExpiresAt: now + 3600,
		})
		if err != nil {
			t.Fatalf("CreateSession(%s): %v", name, err)
		}
		return sess
	}
	k1 := mk(u1.ID, "keep")
	o1 := mk(u1.ID, "other1")
	o2 := mk(u1.ID, "other2")
	otherUser := mk(u2.ID, "user2")

	if err := s.RevokeOtherUserSessions(ctx, u1.ID, k1.ID); err != nil {
		t.Fatalf("RevokeOtherUserSessions: %v", err)
	}
	for _, id := range []string{o1.ID, o2.ID} {
		sess, _ := s.GetSessionByID(ctx, id)
		if !sess.Revoked {
			t.Errorf("session %s should be revoked", id)
		}
	}
	for _, id := range []string{k1.ID, otherUser.ID} {
		sess, _ := s.GetSessionByID(ctx, id)
		if sess.Revoked {
			t.Errorf("session %s should remain active", id)
		}
	}

	if err := s.RevokeAllUserSessions(ctx, u1.ID); err != nil {
		t.Fatalf("RevokeAllUserSessions: %v", err)
	}
	active, err = s.ListActiveUserSessions(ctx, u1.ID, now)
	if err != nil || len(active) != 0 {
		t.Fatalf("active after revoke all = %d, %v; want 0", len(active), err)
	}
	otherGot, _ := s.GetSessionByID(ctx, otherUser.ID)
	if otherGot.Revoked {
		t.Error("RevokeAllUserSessions must not affect other users")
	}
}

func TestPreAuthKeys(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	user := mustUser(t, s, "keyowner")
	org := mustOrg(t, s, "Keys Org", "keys", "")
	otherOrg := mustOrg(t, s, "Other Keys Org", "other-keys", "")

	key, err := s.CreatePreAuthKey(ctx, &PreAuthKey{
		OrgID:     org.ID,
		CreatedBy: user.ID,
		KeyHash:   "hash-abc",
		KeyPrefix: "mvn_abc12345",
		Reusable:  true,
		Ephemeral: true,
		Tags:      []string{"prod", "edge"},
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("CreatePreAuthKey: %v", err)
	}
	if key.ID == "" || key.CreatedAt == 0 {
		t.Fatalf("key not fully populated: %+v", key)
	}

	got, err := s.GetPreAuthKeyByHash(ctx, "hash-abc")
	if err != nil {
		t.Fatalf("GetPreAuthKeyByHash: %v", err)
	}
	if got.ID != key.ID || !got.Reusable || !got.Ephemeral || len(got.Tags) != 2 {
		t.Errorf("unexpected key: %+v", got)
	}

	if err := s.IncrementUsed(ctx, key.ID); err != nil {
		t.Fatalf("IncrementUsed: %v", err)
	}
	if err := s.IncrementUsed(ctx, key.ID); err != nil {
		t.Fatalf("IncrementUsed second: %v", err)
	}
	got, _ = s.GetPreAuthKeyByHash(ctx, "hash-abc")
	if got.UsedCount != 2 {
		t.Errorf("used_count = %d, want 2", got.UsedCount)
	}

	// A minimal key defaults tags to an empty JSON array.
	minKey, err := s.CreatePreAuthKey(ctx, &PreAuthKey{
		OrgID: org.ID, CreatedBy: user.ID, KeyHash: "hash-min", KeyPrefix: "mvn_min",
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("CreatePreAuthKey minimal: %v", err)
	}
	if minKey.Tags == nil || len(minKey.Tags) != 0 {
		t.Errorf("minimal key tags = %#v, want empty slice", minKey.Tags)
	}
	otherKey, err := s.CreatePreAuthKey(ctx, &PreAuthKey{
		OrgID: otherOrg.ID, CreatedBy: user.ID, KeyHash: "hash-other", KeyPrefix: "mvn_other",
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("CreatePreAuthKey other org: %v", err)
	}
	_ = otherKey

	keys, err := s.ListPreAuthKeysByOrg(ctx, org.ID)
	if err != nil {
		t.Fatalf("ListPreAuthKeysByOrg: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("org keys = %d, want 2", len(keys))
	}
	for _, k := range keys {
		if k.OrgID != org.ID {
			t.Errorf("key from wrong org: %+v", k)
		}
	}

	// Duplicate hash fails.
	if _, err := s.CreatePreAuthKey(ctx, &PreAuthKey{
		OrgID: org.ID, CreatedBy: user.ID, KeyHash: "hash-abc", KeyPrefix: "x",
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}); err == nil {
		t.Error("expected duplicate key hash error")
	}
	if _, err := s.CreatePreAuthKey(ctx, &PreAuthKey{OrgID: org.ID, CreatedBy: user.ID}); err == nil {
		t.Error("expected missing key hash error")
	}

	if err := s.RevokePreAuthKey(ctx, key.ID); err != nil {
		t.Fatalf("RevokePreAuthKey: %v", err)
	}
	got, _ = s.GetPreAuthKeyByHash(ctx, "hash-abc")
	if !got.Revoked {
		t.Error("key should be revoked")
	}
	if err := s.RevokePreAuthKey(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("RevokePreAuthKey missing err = %v, want ErrNotFound", err)
	}
	if err := s.IncrementUsed(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("IncrementUsed missing err = %v, want ErrNotFound", err)
	}
}

func TestUsersLoginTrackingAndIdentifiers(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	u, err := s.CreateUser(ctx, "alice", "Alice@Example.com", "password-hash", false)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if u.ID == "" || u.CreatedAt == 0 || u.UpdatedAt == 0 {
		t.Fatalf("user not fully populated: %+v", u)
	}
	if _, err := s.CreateUser(ctx, "alice", "other@example.com", "x", false); err == nil {
		t.Error("expected duplicate username error")
	}
	if _, err := s.CreateUser(ctx, "alice2", "Alice@Example.com", "x", false); err == nil {
		t.Error("expected duplicate email error")
	}

	byID, err := s.GetUserByID(ctx, u.ID)
	if err != nil || byID.Username != "alice" {
		t.Fatalf("GetUserByID = %+v, %v", byID, err)
	}
	byName, err := s.GetUserByIdentifier(ctx, "alice")
	if err != nil || byName.ID != u.ID {
		t.Fatalf("GetUserByIdentifier(username) = %+v, %v", byName, err)
	}
	byEmail, err := s.GetUserByIdentifier(ctx, "Alice@Example.com")
	if err != nil || byEmail.ID != u.ID {
		t.Fatalf("GetUserByIdentifier(email) = %+v, %v", byEmail, err)
	}
	if _, err := s.GetUserByIdentifier(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Errorf("identifier missing err = %v, want ErrNotFound", err)
	}

	if err := s.UpdatePassword(ctx, u.ID, "new-hash"); err != nil {
		t.Fatalf("UpdatePassword: %v", err)
	}
	got, _ := s.GetUserByID(ctx, u.ID)
	if got.PasswordHash != "new-hash" {
		t.Errorf("password hash = %q, want new-hash", got.PasswordHash)
	}
	if err := s.UpdatePassword(ctx, "missing", "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("UpdatePassword missing err = %v, want ErrNotFound", err)
	}

	lockedUntil := time.Now().Add(30 * time.Second).Unix()
	count, err := s.RecordFailedLogin(ctx, u.ID, lockedUntil)
	if err != nil || count != 1 {
		t.Fatalf("RecordFailedLogin = %d, %v; want 1", count, err)
	}
	count, err = s.RecordFailedLogin(ctx, u.ID, lockedUntil)
	if err != nil || count != 2 {
		t.Fatalf("RecordFailedLogin second = %d, %v; want 2", count, err)
	}
	got, _ = s.GetUserByID(ctx, u.ID)
	if got.FailedLoginCount != 2 || got.LockedUntil != lockedUntil {
		t.Errorf("failed login fields not persisted: %+v", got)
	}
	if _, err := s.RecordFailedLogin(ctx, "missing", 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("RecordFailedLogin missing err = %v, want ErrNotFound", err)
	}
	if err := s.ResetFailedLogin(ctx, u.ID); err != nil {
		t.Fatalf("ResetFailedLogin: %v", err)
	}
	got, _ = s.GetUserByID(ctx, u.ID)
	if got.FailedLoginCount != 0 || got.LockedUntil != 0 {
		t.Errorf("failed login not reset: %+v", got)
	}

	// OIDC-only user with NULL password_hash scans as empty string.
	oidcUser, err := s.CreateUser(ctx, "oidconly", "oidc@example.com", "", false)
	if err != nil {
		t.Fatalf("CreateUser oidc: %v", err)
	}
	got, _ = s.GetUserByID(ctx, oidcUser.ID)
	if got.PasswordHash != "" {
		t.Errorf("oidc user password hash = %q, want empty", got.PasswordHash)
	}
	// Clearing a password sets NULL.
	if err := s.UpdatePassword(ctx, u.ID, ""); err != nil {
		t.Fatalf("UpdatePassword clear: %v", err)
	}
	got, _ = s.GetUserByID(ctx, u.ID)
	if got.PasswordHash != "" {
		t.Errorf("cleared password hash = %q, want empty", got.PasswordHash)
	}

	n, err := s.CountUsers(ctx)
	if err != nil || n != 2 {
		t.Fatalf("CountUsers = %d, %v; want 2", n, err)
	}
}

func TestOIDCProvidersAndFederatedIdentities(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	user := mustUser(t, s, "oidcuser")
	org := mustOrg(t, s, "OIDC Org", "oidc", "")

	p1, err := s.CreateOIDCProvider(ctx, &OIDCProvider{
		Name:                 "Provider One",
		IssuerURL:            "https://idp.example.com",
		ClientID:             "client-1",
		ClientSecret:         "secret-1",
		AllowJITProvisioning: true,
		DefaultOrgID:         org.ID,
		Enabled:              true,
	})
	if err != nil {
		t.Fatalf("CreateOIDCProvider: %v", err)
	}
	if p1.ID == "" || p1.Scopes != "openid profile email" || p1.CreatedAt == 0 {
		t.Fatalf("provider defaults not applied: %+v", p1)
	}
	p2, err := s.CreateOIDCProvider(ctx, &OIDCProvider{
		Name: "Provider Two", IssuerURL: "https://idp2.example.com",
		ClientID: "client-2", ClientSecret: "secret-2", Enabled: false,
	})
	if err != nil {
		t.Fatalf("CreateOIDCProvider p2: %v", err)
	}
	if _, err := s.CreateOIDCProvider(ctx, &OIDCProvider{
		Name: "Dup", IssuerURL: "https://idp.example.com", ClientID: "c", ClientSecret: "s",
	}); err == nil {
		t.Error("expected duplicate issuer URL error")
	}

	got, err := s.GetOIDCProviderByID(ctx, p1.ID)
	if err != nil || got.ClientSecret != "secret-1" || got.DefaultOrgID != org.ID || !got.AllowJITProvisioning {
		t.Fatalf("GetOIDCProviderByID = %+v, %v", got, err)
	}
	byIssuer, err := s.GetOIDCProviderByIssuer(ctx, "https://idp.example.com")
	if err != nil || byIssuer.ID != p1.ID {
		t.Fatalf("GetOIDCProviderByIssuer = %+v, %v", byIssuer, err)
	}
	all, err := s.ListOIDCProviders(ctx)
	if err != nil || len(all) != 2 {
		t.Fatalf("ListOIDCProviders = %d, %v", len(all), err)
	}
	enabled, err := s.ListEnabledOIDCProviders(ctx)
	if err != nil || len(enabled) != 1 || enabled[0].ID != p1.ID {
		t.Fatalf("ListEnabledOIDCProviders = %+v, %v", enabled, err)
	}

	// Update disables p1.
	p1.Enabled = false
	p1.Name = "Provider One Updated"
	if err := s.UpdateOIDCProvider(ctx, p1); err != nil {
		t.Fatalf("UpdateOIDCProvider: %v", err)
	}
	got, _ = s.GetOIDCProviderByID(ctx, p1.ID)
	if got.Enabled || got.Name != "Provider One Updated" {
		t.Errorf("provider update not persisted: %+v", got)
	}
	enabled, _ = s.ListEnabledOIDCProviders(ctx)
	if len(enabled) != 0 {
		t.Errorf("enabled providers = %d, want 0", len(enabled))
	}
	p1.Enabled = true
	if err := s.UpdateOIDCProvider(ctx, p1); err != nil {
		t.Fatalf("UpdateOIDCProvider re-enable: %v", err)
	}

	fi, err := s.CreateFederatedIdentity(ctx, &FederatedIdentity{
		UserID: user.ID, ProviderID: p1.ID, Issuer: "https://idp.example.com",
		Subject: "sub-123", Email: "oidc@example.com",
	})
	if err != nil {
		t.Fatalf("CreateFederatedIdentity: %v", err)
	}
	if fi.ID == "" || fi.CreatedAt == 0 {
		t.Fatalf("identity not populated: %+v", fi)
	}
	found, err := s.GetFederatedIdentityByIssuerSub(ctx, "https://idp.example.com", "sub-123")
	if err != nil || found.ID != fi.ID {
		t.Fatalf("GetFederatedIdentityByIssuerSub = %+v, %v", found, err)
	}
	if _, err := s.GetByIssuerSub(ctx, "https://idp.example.com", "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetByIssuerSub missing err = %v, want ErrNotFound", err)
	}
	if _, err := s.CreateFederatedIdentity(ctx, &FederatedIdentity{
		UserID: user.ID, ProviderID: p1.ID, Issuer: "https://idp.example.com", Subject: "sub-123",
	}); err == nil {
		t.Error("expected duplicate (issuer, subject) error")
	}
	list, err := s.ListFederatedIdentitiesByUser(ctx, user.ID)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListFederatedIdentitiesByUser = %+v, %v", list, err)
	}
	listAlias, err := s.ListByUser(ctx, user.ID)
	if err != nil || len(listAlias) != 1 {
		t.Fatalf("ListByUser = %+v, %v", listAlias, err)
	}

	if err := s.DeleteFederatedIdentity(ctx, fi.ID); err != nil {
		t.Fatalf("DeleteFederatedIdentity: %v", err)
	}
	if err := s.DeleteFederatedIdentity(ctx, fi.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("second DeleteFederatedIdentity err = %v, want ErrNotFound", err)
	}

	// Deleting a provider cascades to its federated identities.
	fi2, err := s.CreateFederatedIdentity(ctx, &FederatedIdentity{
		UserID: user.ID, ProviderID: p1.ID, Issuer: "https://idp.example.com", Subject: "sub-456",
	})
	if err != nil {
		t.Fatalf("CreateFederatedIdentity 2: %v", err)
	}
	if err := s.DeleteOIDCProvider(ctx, p1.ID); err != nil {
		t.Fatalf("DeleteOIDCProvider: %v", err)
	}
	if _, err := s.GetFederatedIdentityByIssuerSub(ctx, fi2.Issuer, fi2.Subject); !errors.Is(err, ErrNotFound) {
		t.Errorf("identity should be cascade-deleted, err = %v", err)
	}
	if err := s.DeleteOIDCProvider(ctx, p2.ID); err != nil {
		t.Fatalf("DeleteOIDCProvider p2: %v", err)
	}
	if err := s.DeleteOIDCProvider(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("DeleteOIDCProvider missing err = %v, want ErrNotFound", err)
	}
}

func TestAuditLogs(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	entries := []*AuditLog{
		{EventType: "login_failed", IPAddress: "127.0.0.1", Detail: "bad password", CreatedAt: 100},
		{ActorUserID: "user-1", SessionHash: "abc123", EventType: "login_success", IPAddress: "127.0.0.2", Detail: "", CreatedAt: 200},
		{EventType: "logout", IPAddress: "127.0.0.3", Detail: "bye", CreatedAt: 300},
	}
	for _, e := range entries {
		if err := s.InsertAuditLog(ctx, e); err != nil {
			t.Fatalf("InsertAuditLog: %v", err)
		}
		if e.ID == "" {
			t.Error("audit log ID not populated")
		}
	}
	if err := s.InsertAuditLog(ctx, nil); err == nil {
		t.Error("expected nil audit log error")
	}
	autoTime := &AuditLog{EventType: "auto_time", IPAddress: "127.0.0.4"}
	if err := s.InsertAuditLog(ctx, autoTime); err != nil {
		t.Fatalf("InsertAuditLog auto time: %v", err)
	}
	if autoTime.CreatedAt == 0 {
		t.Error("audit log CreatedAt not populated")
	}

	recent, err := s.ListRecentAuditLogs(ctx, 2)
	if err != nil {
		t.Fatalf("ListRecentAuditLogs: %v", err)
	}
	if len(recent) != 2 {
		t.Fatalf("recent len = %d, want 2", len(recent))
	}
	// auto_time has current timestamp and should be first; 300 second.
	if recent[0].EventType != "auto_time" || recent[1].EventType != "logout" {
		t.Errorf("unexpected ordering: %+v", recent)
	}
	if recent[1].ActorUserID != "" || recent[1].SessionHash != "" {
		t.Errorf("expected empty optional fields: %+v", recent[1])
	}

	all, err := s.ListRecentAuditLogs(ctx, 100)
	if err != nil || len(all) != 4 {
		t.Fatalf("all audit logs = %d, %v; want 4", len(all), err)
	}
	found := false
	for _, l := range all {
		if l.EventType == "login_success" && l.ActorUserID == "user-1" && l.SessionHash == "abc123" {
			found = true
		}
	}
	if !found {
		t.Error("did not find login_success audit entry with actor/session hash")
	}
}

func TestSchemaV2HubSpokeColumns(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	hasColumn := func(table, column string) bool {
		t.Helper()
		rows, err := s.DB().QueryContext(ctx, fmt.Sprintf(`PRAGMA table_info(%s)`, table))
		if err != nil {
			t.Fatalf("PRAGMA table_info(%s): %v", table, err)
		}
		defer rows.Close()
		for rows.Next() {
			var cid int
			var name, ctype string
			var notnull, pk int
			var dflt any
			if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
				t.Fatalf("scan table_info: %v", err)
			}
			if name == column {
				return true
			}
		}
		return false
	}

	if !hasColumn("organizations", "topology_mode") {
		t.Error("organizations missing topology_mode column")
	}
	if !hasColumn("nodes", "is_hub") {
		t.Error("nodes missing is_hub column")
	}
	if !hasColumn("nodes", "hub_node_id") {
		t.Error("nodes missing hub_node_id column")
	}

	var orgMode string
	if err := s.DB().QueryRowContext(ctx, `SELECT dflt_value FROM pragma_table_info('organizations') WHERE name = 'topology_mode'`).Scan(&orgMode); err != nil {
		t.Fatalf("query topology_mode default: %v", err)
	}
	if !strings.Contains(orgMode, "mesh") {
		t.Errorf("topology_mode default = %q, want mesh", orgMode)
	}

	org := mustOrg(t, s, "Schema Org", "schema-org", "")
	if org.TopologyMode != "mesh" {
		t.Errorf("new org topology mode = %q, want mesh", org.TopologyMode)
	}
	n := mustNode(t, s, org.ID, "schema-node")
	if n.IsHub || n.HubNodeID != "" {
		t.Errorf("new node hub fields = is_hub %v hub_node_id %q, want false/empty", n.IsHub, n.HubNodeID)
	}
	loaded, err := s.GetNodeByID(ctx, n.ID)
	if err != nil {
		t.Fatalf("GetNodeByID: %v", err)
	}
	if loaded.IsHub || loaded.HubNodeID != "" {
		t.Errorf("loaded node hub fields = is_hub %v hub_node_id %q, want false/empty", loaded.IsHub, loaded.HubNodeID)
	}
}

func TestSchemaV3NATTraversalColumns(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	hasColumn := func(table, column string) bool {
		t.Helper()
		rows, err := s.DB().QueryContext(ctx, fmt.Sprintf(`PRAGMA table_info(%s)`, table))
		if err != nil {
			t.Fatalf("PRAGMA table_info(%s): %v", table, err)
		}
		defer rows.Close()
		for rows.Next() {
			var cid int
			var name, ctype string
			var notnull, pk int
			var dflt any
			if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
				t.Fatalf("scan table_info: %v", err)
			}
			if name == column {
				return true
			}
		}
		return false
	}

	for _, column := range []string{
		"local_endpoints", "relay_port", "hub_latencies", "connection_mode", "relay_hub_id",
	} {
		if !hasColumn("nodes", column) {
			t.Errorf("nodes missing %s column", column)
		}
	}

	org := mustOrg(t, s, "NAT Org", "nat-org", "")
	n := mustNode(t, s, org.ID, "nat-node")
	if n.LocalEndpoints == nil || len(n.LocalEndpoints) != 0 {
		t.Errorf("new node local_endpoints = %#v, want empty non-nil slice", n.LocalEndpoints)
	}
	if n.RelayPort != 0 {
		t.Errorf("new node relay_port = %d, want 0", n.RelayPort)
	}
	if n.HubLatencies == nil || len(n.HubLatencies) != 0 {
		t.Errorf("new node hub_latencies = %#v, want empty non-nil map", n.HubLatencies)
	}
	if n.ConnectionMode != "direct" {
		t.Errorf("new node connection_mode = %q, want direct", n.ConnectionMode)
	}
	if n.RelayHubID != "" {
		t.Errorf("new node relay_hub_id = %q, want empty", n.RelayHubID)
	}

	registered, err := s.RegisterNode(ctx, &Node{
		OrgID:          org.ID,
		Name:           "nat-registered",
		Hostname:       "nat-registered.example.com",
		PublicKey:      "pub-nat-registered",
		TokenHash:      "tok-nat-registered",
		LocalEndpoints: []string{"192.168.1.10:51820", "10.0.0.10:51820"},
		RelayPort:      51821,
		HubLatencies:   map[string]int64{"hub-a": 12},
		ConnectionMode: "relayed",
		RelayHubID:     "hub-a",
	})
	if err != nil {
		t.Fatalf("RegisterNode with NAT fields: %v", err)
	}
	loaded, err := s.GetNodeByID(ctx, registered.ID)
	if err != nil {
		t.Fatalf("GetNodeByID: %v", err)
	}
	if len(loaded.LocalEndpoints) != 2 || loaded.LocalEndpoints[0] != "192.168.1.10:51820" {
		t.Errorf("loaded local_endpoints = %#v", loaded.LocalEndpoints)
	}
	if loaded.RelayPort != 51821 || loaded.ConnectionMode != "relayed" || loaded.RelayHubID != "hub-a" {
		t.Errorf("loaded NAT fields = relay_port %d mode %q hub %q", loaded.RelayPort, loaded.ConnectionMode, loaded.RelayHubID)
	}
	if loaded.HubLatencies["hub-a"] != 12 {
		t.Errorf("loaded hub_latencies = %#v, want hub-a=12", loaded.HubLatencies)
	}

	if err := s.UpdateNodeSyncFull(ctx, n.ID, NodeSyncUpdate{
		Endpoint:       "203.0.113.5:51820",
		ListenPort:     51820,
		LocalEndpoints: []string{"192.168.1.5:51820"},
		RelayPort:      51822,
		HubLatencies:   map[string]int64{"hub-a": 8, "hub-b": 45},
		ConnectionMode: "relayed",
		RelayHubID:     "hub-a",
		RxBytes:        123,
		TxBytes:        456,
	}); err != nil {
		t.Fatalf("UpdateNodeSyncFull: %v", err)
	}
	synced, err := s.GetNodeByID(ctx, n.ID)
	if err != nil {
		t.Fatalf("GetNodeByID after sync: %v", err)
	}
	if synced.Endpoint != "203.0.113.5:51820" || synced.ListenPort != 51820 ||
		synced.RelayPort != 51822 || synced.ConnectionMode != "relayed" ||
		synced.RelayHubID != "hub-a" || synced.RxBytes != 123 || synced.TxBytes != 456 ||
		synced.LastSeenAt == 0 {
		t.Errorf("sync fields not persisted: %+v", synced)
	}
	if len(synced.LocalEndpoints) != 1 || synced.LocalEndpoints[0] != "192.168.1.5:51820" {
		t.Errorf("synced local_endpoints = %#v", synced.LocalEndpoints)
	}
	if synced.HubLatencies["hub-a"] != 8 || synced.HubLatencies["hub-b"] != 45 {
		t.Errorf("synced hub_latencies = %#v", synced.HubLatencies)
	}
}

func TestListOrgHubs(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	org1 := mustOrg(t, s, "Org Hubs 1", "org-hubs-1", "")
	org2 := mustOrg(t, s, "Org Hubs 2", "org-hubs-2", "")

	hub1 := mustNode(t, s, org1.ID, "hub1")
	hub2 := mustNode(t, s, org1.ID, "hub2")
	nonHub := mustNode(t, s, org1.ID, "nonhub")
	unauthHub := mustNode(t, s, org1.ID, "unauthhub")
	otherHub := mustNode(t, s, org2.ID, "otherhub")

	if _, err := s.DB().ExecContext(ctx, `UPDATE nodes SET created_at = 100 WHERE id = ?`, hub1.ID); err != nil {
		t.Fatalf("set hub1 created_at: %v", err)
	}
	if _, err := s.DB().ExecContext(ctx, `UPDATE nodes SET created_at = 50 WHERE id = ?`, hub2.ID); err != nil {
		t.Fatalf("set hub2 created_at: %v", err)
	}

	promote := func(n *Node, authorized bool) {
		t.Helper()
		reloaded, err := s.GetNodeByID(ctx, n.ID)
		if err != nil {
			t.Fatalf("GetNodeByID(%s): %v", n.Name, err)
		}
		reloaded.IsHub = true
		reloaded.Authorized = authorized
		if err := s.UpdateNode(ctx, reloaded); err != nil {
			t.Fatalf("UpdateNode(%s): %v", n.Name, err)
		}
	}
	promote(hub1, true)
	promote(hub2, true)
	promote(unauthHub, false)
	promote(otherHub, true)
	_ = nonHub

	hubs, err := s.ListOrgHubs(ctx, org1.ID, "")
	if err != nil {
		t.Fatalf("ListOrgHubs: %v", err)
	}
	if len(hubs) != 2 || hubs[0].ID != hub2.ID || hubs[1].ID != hub1.ID {
		t.Fatalf("ListOrgHubs = %+v, want [hub2,hub1] ordered by created_at,id", hubs)
	}

	excluded, err := s.ListOrgHubs(ctx, org1.ID, hub1.ID)
	if err != nil {
		t.Fatalf("ListOrgHubs exclude: %v", err)
	}
	if len(excluded) != 1 || excluded[0].ID != hub2.ID {
		t.Fatalf("ListOrgHubs exclude hub1 = %+v, want [hub2]", excluded)
	}

	otherHubs, err := s.ListOrgHubs(ctx, org2.ID, "")
	if err != nil {
		t.Fatalf("ListOrgHubs org2: %v", err)
	}
	if len(otherHubs) != 1 || otherHubs[0].ID != otherHub.ID {
		t.Fatalf("ListOrgHubs org2 = %+v, want [otherHub]", otherHubs)
	}

	empty, err := s.ListOrgHubs(ctx, org2.ID, otherHub.ID)
	if err != nil {
		t.Fatalf("ListOrgHubs empty: %v", err)
	}
	if empty == nil || len(empty) != 0 {
		t.Errorf("ListOrgHubs empty = %#v, want empty non-nil slice", empty)
	}
}

func TestHubSpokeLatencySortedPrimaryHub(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	org := mustOrg(t, s, "Latency Org", "latency-org", "")
	if _, err := s.UpdateOrg(ctx, org.ID, org.Name, "hub-spoke"); err != nil {
		t.Fatalf("UpdateOrg hub-spoke: %v", err)
	}

	hub1 := mustNode(t, s, org.ID, "lat-hub1")
	hub2 := mustNode(t, s, org.ID, "lat-hub2")
	hub3 := mustNode(t, s, org.ID, "lat-hub3")
	spoke := mustNode(t, s, org.ID, "lat-spoke")

	if _, err := s.DB().ExecContext(ctx, `UPDATE nodes SET created_at = 100 WHERE id = ?`, hub1.ID); err != nil {
		t.Fatalf("set hub1 created_at: %v", err)
	}
	if _, err := s.DB().ExecContext(ctx, `UPDATE nodes SET created_at = 200 WHERE id = ?`, hub2.ID); err != nil {
		t.Fatalf("set hub2 created_at: %v", err)
	}
	if _, err := s.DB().ExecContext(ctx, `UPDATE nodes SET created_at = 300 WHERE id = ?`, hub3.ID); err != nil {
		t.Fatalf("set hub3 created_at: %v", err)
	}
	if _, err := s.DB().ExecContext(ctx, `UPDATE nodes SET created_at = 400 WHERE id = ?`, spoke.ID); err != nil {
		t.Fatalf("set spoke created_at: %v", err)
	}

	for _, hub := range []*Node{hub1, hub2, hub3} {
		n, err := s.GetNodeByID(ctx, hub.ID)
		if err != nil {
			t.Fatalf("GetNodeByID(%s): %v", hub.Name, err)
		}
		n.IsHub = true
		if err := s.UpdateNode(ctx, n); err != nil {
			t.Fatalf("UpdateNode(%s): %v", hub.Name, err)
		}
	}

	contains := func(values []string, want string) bool {
		for _, v := range values {
			if v == want {
				return true
			}
		}
		return false
	}

	// hub2 has the lowest measured latency (8ms) and must become primary even
	// though hub1 was created earlier (100 vs 200). hub3 is unmeasured and must
	// sort after measured hubs.
	if err := s.UpdateNodeSyncFull(ctx, spoke.ID, NodeSyncUpdate{
		Endpoint:       "198.51.100.9:51820",
		ListenPort:     51820,
		LocalEndpoints: []string{"192.168.1.9:51820"},
		RelayPort:      51821,
		HubLatencies:   map[string]int64{hub1.ID: 45, hub2.ID: 8},
		ConnectionMode: "relayed",
		RelayHubID:     hub2.ID,
	}); err != nil {
		t.Fatalf("UpdateNodeSyncFull: %v", err)
	}
	peers, err := s.ListActivePeersForNode(ctx, spoke.ID)
	if err != nil {
		t.Fatalf("ListActivePeersForNode: %v", err)
	}
	if len(peers) != 3 {
		t.Fatalf("peers = %+v, want 3 hubs", peers)
	}
	if peers[0].ID != hub2.ID || peers[1].ID != hub1.ID || peers[2].ID != hub3.ID {
		t.Fatalf("peer order = [%s,%s,%s], want [hub2,hub1,hub3]",
			peers[0].ID, peers[1].ID, peers[2].ID)
	}
	if !contains(peers[0].AllowedIPs, org.CIDR) {
		t.Errorf("latency-selected primary hub2 AllowedIPs missing org CIDR %q: %v", org.CIDR, peers[0].AllowedIPs)
	}
	if contains(peers[1].AllowedIPs, org.CIDR) {
		t.Errorf("secondary hub1 must not receive org CIDR: %v", peers[1].AllowedIPs)
	}
	if contains(peers[2].AllowedIPs, org.CIDR) {
		t.Errorf("unmeasured hub3 must not receive org CIDR: %v", peers[2].AllowedIPs)
	}

	// Equal measured latencies tie-break by original created_at, id order.
	if err := s.UpdateNodeSyncFull(ctx, spoke.ID, NodeSyncUpdate{
		Endpoint:       "198.51.100.9:51820",
		ListenPort:     51820,
		HubLatencies:   map[string]int64{hub1.ID: 10, hub2.ID: 10},
		ConnectionMode: "relayed",
		RelayHubID:     hub1.ID,
	}); err != nil {
		t.Fatalf("UpdateNodeSyncFull tie: %v", err)
	}
	peers, err = s.ListActivePeersForNode(ctx, spoke.ID)
	if err != nil {
		t.Fatalf("ListActivePeersForNode tie: %v", err)
	}
	if len(peers) != 3 || peers[0].ID != hub1.ID || peers[1].ID != hub2.ID || peers[2].ID != hub3.ID {
		t.Fatalf("tie peer order = %+v, want [hub1,hub2,hub3]", peers)
	}
	if !contains(peers[0].AllowedIPs, org.CIDR) {
		t.Errorf("tie primary hub1 AllowedIPs missing org CIDR %q: %v", org.CIDR, peers[0].AllowedIPs)
	}
}

func TestUpdateOrgTopologyMode(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	org := mustOrg(t, s, "Topology Org", "topology-org", "")
	user := mustUser(t, s, "topologyuser")
	if _, err := s.AddMember(ctx, org.ID, user.ID, "owner"); err != nil {
		t.Fatalf("AddMember: %v", err)
	}

	updated, err := s.UpdateOrg(ctx, org.ID, "Renamed Org", "hub-spoke")
	if err != nil {
		t.Fatalf("UpdateOrg hub-spoke: %v", err)
	}
	if updated.Name != "Renamed Org" || updated.TopologyMode != "hub-spoke" {
		t.Fatalf("updated org = %+v, want renamed hub-spoke", updated)
	}
	got, err := s.GetOrgByID(ctx, org.ID)
	if err != nil || got.TopologyMode != "hub-spoke" || got.Name != "Renamed Org" {
		t.Fatalf("GetOrgByID after update = %+v, %v", got, err)
	}
	orgs, err := s.ListUserOrgs(ctx, user.ID)
	if err != nil || len(orgs) != 1 || orgs[0].TopologyMode != "hub-spoke" {
		t.Fatalf("ListUserOrgs = %+v, %v", orgs, err)
	}

	updated, err = s.UpdateOrg(ctx, org.ID, "Renamed Org", "mesh")
	if err != nil || updated.TopologyMode != "mesh" {
		t.Fatalf("UpdateOrg mesh = %+v, %v", updated, err)
	}
	if _, err := s.UpdateOrg(ctx, org.ID, "Bad", "star"); err == nil {
		t.Error("expected invalid topology mode error")
	}
	if _, err := s.UpdateOrg(ctx, org.ID, "", "mesh"); err == nil {
		t.Error("expected empty name error")
	}
	if _, err := s.UpdateOrg(ctx, "missing", "Name", "mesh"); !errors.Is(err, ErrNotFound) {
		t.Errorf("UpdateOrg missing err = %v, want ErrNotFound", err)
	}
}

func TestHubSpokePeerComputation(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	org := mustOrg(t, s, "Hub Spoke Org", "hub-spoke", "")
	if _, err := s.UpdateOrg(ctx, org.ID, org.Name, "hub-spoke"); err != nil {
		t.Fatalf("UpdateOrg hub-spoke: %v", err)
	}

	hub1 := mustNode(t, s, org.ID, "hub1")
	hub2 := mustNode(t, s, org.ID, "hub2")
	pinned1 := mustNode(t, s, org.ID, "pinned1")
	pinned2 := mustNode(t, s, org.ID, "pinned2")
	unpinned := mustNode(t, s, org.ID, "unpinned")

	setNode := func(n *Node, isHub bool, hubNodeID string, allowed []string) *Node {
		t.Helper()
		n.IsHub = isHub
		n.HubNodeID = hubNodeID
		n.AllowedIPs = allowed
		if err := s.UpdateNode(ctx, n); err != nil {
			t.Fatalf("UpdateNode(%s): %v", n.Name, err)
		}
		got, err := s.GetNodeByID(ctx, n.ID)
		if err != nil {
			t.Fatalf("GetNodeByID(%s): %v", n.Name, err)
		}
		return got
	}
	// Deterministic ordering for primary hub selection.
	setCreatedAt := func(id string, ts int64) {
		t.Helper()
		if _, err := s.DB().ExecContext(ctx, `UPDATE nodes SET created_at = ? WHERE id = ?`, ts, id); err != nil {
			t.Fatalf("set created_at: %v", err)
		}
	}
	setCreatedAt(hub1.ID, 100)
	setCreatedAt(hub2.ID, 200)
	setCreatedAt(pinned1.ID, 300)
	setCreatedAt(pinned2.ID, 400)
	setCreatedAt(unpinned.ID, 500)

	hub1 = setNode(hub1, true, "", []string{"10.1.0.0/24", "10.99.0.0/24"})
	hub2 = setNode(hub2, true, "", []string{"10.2.0.0/24", "10.99.0.0/24"})
	pinned1 = setNode(pinned1, false, hub2.ID, []string{"10.10.0.0/24"})
	pinned2 = setNode(pinned2, false, hub1.ID, []string{"10.20.0.0/24"})
	unpinned = setNode(unpinned, false, "", []string{"10.30.0.0/24"})

	peerByID := func(peers []Node) map[string]Node {
		t.Helper()
		out := make(map[string]Node, len(peers))
		for _, p := range peers {
			out[p.ID] = p
		}
		return out
	}
	contains := func(values []string, want string) bool {
		for _, v := range values {
			if v == want {
				return true
			}
		}
		return false
	}
	countValue := func(values []string, want string) int {
		n := 0
		for _, v := range values {
			if v == want {
				n++
			}
		}
		return n
	}

	// Hub sees other hubs plus spokes pinned to itself or unpinned.
	h1Peers, err := s.ListActivePeersForNode(ctx, hub1.ID)
	if err != nil {
		t.Fatalf("ListActivePeersForNode(hub1): %v", err)
	}
	if len(h1Peers) != 3 {
		t.Fatalf("hub1 peers = %d (%+v), want hub2, pinned2, unpinned", len(h1Peers), h1Peers)
	}
	h1Map := peerByID(h1Peers)
	if _, ok := h1Map[hub2.ID]; !ok {
		t.Error("hub1 missing hub2 peer")
	}
	if _, ok := h1Map[pinned2.ID]; !ok {
		t.Error("hub1 missing spoke pinned to hub1")
	}
	if _, ok := h1Map[unpinned.ID]; !ok {
		t.Error("hub1 missing unpinned spoke")
	}
	if _, ok := h1Map[pinned1.ID]; ok {
		t.Error("hub1 must not directly peer with spoke pinned to hub2")
	}
	h2Peer := h1Map[hub2.ID]
	for _, want := range []string{"10.2.0.0/24", "10.99.0.0/24", pinned1.MeshIP + "/32", "10.10.0.0/24"} {
		if !contains(h2Peer.AllowedIPs, want) {
			t.Errorf("hub1->hub2 AllowedIPs missing %q: %v", want, h2Peer.AllowedIPs)
		}
	}
	if got := h1Map[pinned2.ID].AllowedIPs; len(got) != 1 || got[0] != "10.20.0.0/24" {
		t.Errorf("hub1->pinned2 AllowedIPs = %v, want [10.20.0.0/24]", got)
	}
	if got := h1Map[unpinned.ID].AllowedIPs; len(got) != 1 || got[0] != "10.30.0.0/24" {
		t.Errorf("hub1->unpinned AllowedIPs = %v, want [10.30.0.0/24]", got)
	}

	// Pinned spoke sees only its hub, with org CIDR plus all other authorized
	// nodes' extra AllowedIPs (deduplicated, excluding self).
	pinned1Peers, err := s.ListActivePeersForNode(ctx, pinned1.ID)
	if err != nil {
		t.Fatalf("ListActivePeersForNode(pinned1): %v", err)
	}
	if len(pinned1Peers) != 1 || pinned1Peers[0].ID != hub2.ID {
		t.Fatalf("pinned1 peers = %+v, want only hub2", pinned1Peers)
	}
	p1Allowed := pinned1Peers[0].AllowedIPs
	if !contains(p1Allowed, org.CIDR) {
		t.Errorf("pinned spoke hub AllowedIPs missing org CIDR %q: %v", org.CIDR, p1Allowed)
	}
	for _, want := range []string{"10.1.0.0/24", "10.2.0.0/24", "10.99.0.0/24", "10.20.0.0/24", "10.30.0.0/24"} {
		if !contains(p1Allowed, want) {
			t.Errorf("pinned spoke hub AllowedIPs missing %q: %v", want, p1Allowed)
		}
	}
	if contains(p1Allowed, "10.10.0.0/24") {
		t.Errorf("pinned spoke hub AllowedIPs must exclude self extra CIDR: %v", p1Allowed)
	}
	if countValue(p1Allowed, "10.99.0.0/24") != 1 {
		t.Errorf("pinned spoke AllowedIPs contains duplicate 10.99.0.0/24: %v", p1Allowed)
	}
	if countValue(p1Allowed, org.CIDR) != 1 {
		t.Errorf("pinned spoke AllowedIPs contains duplicate org CIDR: %v", p1Allowed)
	}

	// Unpinned spoke sees all hubs with no exact CIDR duplicated across peers.
	unpinnedPeers, err := s.ListActivePeersForNode(ctx, unpinned.ID)
	if err != nil {
		t.Fatalf("ListActivePeersForNode(unpinned): %v", err)
	}
	if len(unpinnedPeers) != 2 {
		t.Fatalf("unpinned peers = %+v, want two hubs", unpinnedPeers)
	}
	if unpinnedPeers[0].ID != hub1.ID || unpinnedPeers[1].ID != hub2.ID {
		t.Fatalf("unpinned peer order = [%s,%s], want primary hub1 then hub2", unpinnedPeers[0].ID, unpinnedPeers[1].ID)
	}
	primaryAllowed := unpinnedPeers[0].AllowedIPs
	secondaryAllowed := unpinnedPeers[1].AllowedIPs
	if !contains(primaryAllowed, org.CIDR) {
		t.Errorf("primary hub AllowedIPs missing org CIDR: %v", primaryAllowed)
	}
	if contains(secondaryAllowed, org.CIDR) {
		t.Errorf("secondary hub must not receive org CIDR: %v", secondaryAllowed)
	}
	if !contains(primaryAllowed, "10.1.0.0/24") || !contains(primaryAllowed, "10.20.0.0/24") {
		t.Errorf("primary hub AllowedIPs missing unassigned extras: %v", primaryAllowed)
	}
	for _, want := range []string{"10.2.0.0/24", "10.99.0.0/24", pinned1.MeshIP + "/32", "10.10.0.0/24"} {
		if !contains(secondaryAllowed, want) {
			t.Errorf("secondary hub AllowedIPs missing %q: %v", want, secondaryAllowed)
		}
	}
	if contains(secondaryAllowed, "10.1.0.0/24") || contains(secondaryAllowed, "10.20.0.0/24") {
		t.Errorf("secondary hub received primary-assigned extras: %v", secondaryAllowed)
	}
	acrossPeers := map[string]int{}
	for _, peer := range unpinnedPeers {
		for _, cidr := range peer.AllowedIPs {
			acrossPeers[cidr]++
		}
	}
	for cidr, count := range acrossPeers {
		if count != 1 {
			t.Errorf("CIDR %q appears %d times across unpinned spoke peers", cidr, count)
		}
	}

	// Demoting a hub clears hub_node_id on spokes pinned to it in the org.
	hub2.IsHub = false
	if err := s.UpdateNode(ctx, hub2); err != nil {
		t.Fatalf("UpdateNode demote hub2: %v", err)
	}
	reloadedPinned1, err := s.GetNodeByID(ctx, pinned1.ID)
	if err != nil {
		t.Fatalf("GetNodeByID(pinned1): %v", err)
	}
	if reloadedPinned1.HubNodeID != "" {
		t.Errorf("pinned1 hub_node_id after demotion = %q, want empty", reloadedPinned1.HubNodeID)
	}
	reloadedPinned2, err := s.GetNodeByID(ctx, pinned2.ID)
	if err != nil {
		t.Fatalf("GetNodeByID(pinned2): %v", err)
	}
	if reloadedPinned2.HubNodeID != hub1.ID {
		t.Errorf("pinned2 hub_node_id = %q, want %q", reloadedPinned2.HubNodeID, hub1.ID)
	}

	// Zero authorized hubs yields an empty peer list for spokes.
	hub1.IsHub = false
	if err := s.UpdateNode(ctx, hub1); err != nil {
		t.Fatalf("UpdateNode demote hub1: %v", err)
	}
	zeroPeers, err := s.ListActivePeersForNode(ctx, unpinned.ID)
	if err != nil {
		t.Fatalf("ListActivePeersForNode with zero hubs: %v", err)
	}
	if zeroPeers == nil || len(zeroPeers) != 0 {
		t.Errorf("zero-hub peers = %#v, want empty non-nil slice", zeroPeers)
	}
}

func TestSecretsOmittedFromJSON(t *testing.T) {
	cases := []struct {
		name      string
		value     any
		forbidden []string
	}{
		{
			name:      "user",
			value:     User{PasswordHash: "super-secret-hash"},
			forbidden: []string{"PasswordHash", "password_hash", "super-secret-hash"},
		},
		{
			name:      "session",
			value:     Session{VerifierHash: "super-secret-verifier"},
			forbidden: []string{"VerifierHash", "verifier_hash", "super-secret-verifier"},
		},
		{
			name:      "oidc provider",
			value:     OIDCProvider{ClientSecret: "super-secret-client"},
			forbidden: []string{"ClientSecret", "client_secret", "super-secret-client"},
		},
		{
			name:      "pre-auth key",
			value:     PreAuthKey{KeyHash: "super-secret-keyhash"},
			forbidden: []string{"KeyHash", "key_hash", "super-secret-keyhash"},
		},
		{
			name:      "node",
			value:     Node{TokenHash: "super-secret-tokenhash"},
			forbidden: []string{"TokenHash", "token_hash", "super-secret-tokenhash"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := json.Marshal(tc.value)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			out := string(b)
			for _, needle := range tc.forbidden {
				if strings.Contains(out, needle) {
					t.Errorf("JSON %s contains forbidden %q", out, needle)
				}
			}
		})
	}
}

func TestSchemaV4DNSAndInterfaceIPs(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	hasColumn := func(table, column string) bool {
		t.Helper()
		rows, err := s.DB().QueryContext(ctx, fmt.Sprintf(`PRAGMA table_info(%s)`, table))
		if err != nil {
			t.Fatalf("PRAGMA table_info(%s): %v", table, err)
		}
		defer rows.Close()
		for rows.Next() {
			var cid int
			var name, ctype string
			var notnull, pk int
			var dflt any
			if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
				t.Fatalf("scan table_info: %v", err)
			}
			if name == column {
				return true
			}
		}
		return false
	}
	for _, column := range []string{"dns_enabled", "dns_resolvers", "interface_ips"} {
		if !hasColumn("nodes", column) {
			t.Errorf("nodes missing %s column", column)
		}
	}

	orgA := mustOrg(t, s, "DNS Org A", "dns-org-a", "")
	orgB := mustOrg(t, s, "DNS Org B", "dns-org-b", "")
	n1 := mustNode(t, s, orgA.ID, "dns-node1")
	n2 := mustNode(t, s, orgA.ID, "dns-node2")
	n3 := mustNode(t, s, orgA.ID, "dns-node3")
	other := mustNode(t, s, orgB.ID, "dns-other")

	if n1.DNSEnabled {
		t.Error("new node dns_enabled should default false")
	}
	if n1.DNSResolvers == nil || len(n1.DNSResolvers) != 0 {
		t.Errorf("new node dns_resolvers = %#v, want empty non-nil slice", n1.DNSResolvers)
	}
	if n1.InterfaceIPs == nil || len(n1.InterfaceIPs) != 0 {
		t.Errorf("new node interface_ips = %#v, want empty non-nil map", n1.InterfaceIPs)
	}

	loaded, err := s.GetNodeByID(ctx, n1.ID)
	if err != nil {
		t.Fatalf("GetNodeByID(n1): %v", err)
	}
	loaded.DNSEnabled = true
	loaded.DNSResolvers = []string{"1.1.1.1:53", "8.8.8.8:5353"}
	if err := s.UpdateNode(ctx, loaded); err != nil {
		t.Fatalf("UpdateNode DNS fields: %v", err)
	}
	reloaded, err := s.GetNodeByID(ctx, n1.ID)
	if err != nil {
		t.Fatalf("GetNodeByID(n1 after update): %v", err)
	}
	if !reloaded.DNSEnabled || len(reloaded.DNSResolvers) != 2 ||
		reloaded.DNSResolvers[0] != "1.1.1.1:53" || reloaded.DNSResolvers[1] != "8.8.8.8:5353" {
		t.Errorf("DNS fields not persisted: %+v", reloaded)
	}

	if err := s.UpdateNodeSyncFull(ctx, n1.ID, NodeSyncUpdate{
		Endpoint:   "203.0.113.7:51820",
		ListenPort: 51820,
		InterfaceIPs: map[string][]string{
			"eth0": {"192.168.1.10", "fe80::1"},
			"wg0":  {"100.64.1.1"},
		},
	}); err != nil {
		t.Fatalf("UpdateNodeSyncFull interface_ips: %v", err)
	}
	reloaded, err = s.GetNodeByID(ctx, n1.ID)
	if err != nil {
		t.Fatalf("GetNodeByID(n1 after sync): %v", err)
	}
	if len(reloaded.InterfaceIPs) != 2 ||
		len(reloaded.InterfaceIPs["eth0"]) != 2 || reloaded.InterfaceIPs["eth0"][0] != "192.168.1.10" ||
		len(reloaded.InterfaceIPs["wg0"]) != 1 || reloaded.InterfaceIPs["wg0"][0] != "100.64.1.1" {
		t.Errorf("interface_ips not persisted: %#v", reloaded.InterfaceIPs)
	}

	// A nil InterfaceIPs leaves the existing map untouched.
	if err := s.UpdateNodeSyncFull(ctx, n1.ID, NodeSyncUpdate{
		Endpoint:   "203.0.113.8:51820",
		ListenPort: 51820,
	}); err != nil {
		t.Fatalf("UpdateNodeSyncFull nil interface_ips: %v", err)
	}
	reloaded, err = s.GetNodeByID(ctx, n1.ID)
	if err != nil {
		t.Fatalf("GetNodeByID(n1 after nil sync): %v", err)
	}
	if len(reloaded.InterfaceIPs) != 2 || reloaded.InterfaceIPs["eth0"][0] != "192.168.1.10" {
		t.Errorf("nil interface_ips should preserve existing value: %#v", reloaded.InterfaceIPs)
	}

	// Registration persists DNS fields and interface IPs as well.
	registered, err := s.RegisterNode(ctx, &Node{
		OrgID:          orgA.ID,
		Name:           "dns-registered",
		Hostname:       "dns-registered.example.com",
		PublicKey:      "pub-dns-registered",
		TokenHash:      "tok-dns-registered",
		DNSEnabled:     true,
		DNSResolvers:   []string{"9.9.9.9:53"},
		InterfaceIPs:   map[string][]string{"enp0s3": {"10.0.0.5"}},
		ConnectionMode: "direct",
	})
	if err != nil {
		t.Fatalf("RegisterNode with DNS fields: %v", err)
	}
	regReloaded, err := s.GetNodeByID(ctx, registered.ID)
	if err != nil {
		t.Fatalf("GetNodeByID(registered): %v", err)
	}
	if !regReloaded.DNSEnabled || len(regReloaded.DNSResolvers) != 1 ||
		regReloaded.DNSResolvers[0] != "9.9.9.9:53" ||
		len(regReloaded.InterfaceIPs["enp0s3"]) != 1 ||
		regReloaded.InterfaceIPs["enp0s3"][0] != "10.0.0.5" {
		t.Errorf("registered DNS fields not persisted: %+v", regReloaded)
	}

	// Unauthorize n3, then verify ListAuthorizedOrgNodes filters and orders.
	n3Loaded, err := s.GetNodeByID(ctx, n3.ID)
	if err != nil {
		t.Fatalf("GetNodeByID(n3): %v", err)
	}
	n3Loaded.Authorized = false
	if err := s.UpdateNode(ctx, n3Loaded); err != nil {
		t.Fatalf("UpdateNode unauthorize n3: %v", err)
	}
	if _, err := s.DB().ExecContext(ctx, `UPDATE nodes SET created_at = 100 WHERE id = ?`, n2.ID); err != nil {
		t.Fatalf("set n2 created_at: %v", err)
	}
	if _, err := s.DB().ExecContext(ctx, `UPDATE nodes SET created_at = 200 WHERE id = ?`, n1.ID); err != nil {
		t.Fatalf("set n1 created_at: %v", err)
	}
	if _, err := s.DB().ExecContext(ctx, `UPDATE nodes SET created_at = 50 WHERE id = ?`, n3.ID); err != nil {
		t.Fatalf("set n3 created_at: %v", err)
	}

	authorized, err := s.ListAuthorizedOrgNodes(ctx, orgA.ID)
	if err != nil {
		t.Fatalf("ListAuthorizedOrgNodes(orgA): %v", err)
	}
	if len(authorized) != 3 {
		t.Fatalf("authorized orgA nodes = %d (%+v), want n2, n1, registered", len(authorized), authorized)
	}
	if authorized[0].ID != n2.ID || authorized[1].ID != n1.ID || authorized[2].ID != registered.ID {
		t.Errorf("authorized order = [%s,%s,%s], want [n2,n1,registered]",
			authorized[0].ID, authorized[1].ID, authorized[2].ID)
	}
	for _, n := range authorized {
		if n.ID == n3.ID || n.ID == other.ID || n.OrgID != orgA.ID {
			t.Errorf("unexpected node in authorized list: %+v", n)
		}
	}

	authorizedB, err := s.ListAuthorizedOrgNodes(ctx, orgB.ID)
	if err != nil {
		t.Fatalf("ListAuthorizedOrgNodes(orgB): %v", err)
	}
	if len(authorizedB) != 1 || authorizedB[0].ID != other.ID {
		t.Errorf("authorized orgB nodes = %+v, want only other", authorizedB)
	}
}

func TestSchemaV5ExitNodeColumns(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	hasColumn := func(table, column string) bool {
		t.Helper()
		rows, err := s.DB().QueryContext(ctx, fmt.Sprintf(`PRAGMA table_info(%s)`, table))
		if err != nil {
			t.Fatalf("PRAGMA table_info(%s): %v", table, err)
		}
		defer rows.Close()
		for rows.Next() {
			var cid int
			var name, ctype string
			var notnull, pk int
			var dflt any
			if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
				t.Fatalf("scan table_info: %v", err)
			}
			if name == column {
				return true
			}
		}
		return false
	}

	for _, column := range []string{"is_exit_node", "exit_node_id"} {
		if !hasColumn("nodes", column) {
			t.Errorf("nodes missing %s column", column)
		}
	}

	org := mustOrg(t, s, "Exit Schema Org", "exit-schema-org", "")
	n := mustNode(t, s, org.ID, "exit-schema-node")
	if n.IsExitNode || n.ExitNodeID != "" {
		t.Errorf("new node exit fields = is_exit_node %v exit_node_id %q, want false/empty", n.IsExitNode, n.ExitNodeID)
	}
	loaded, err := s.GetNodeByID(ctx, n.ID)
	if err != nil {
		t.Fatalf("GetNodeByID: %v", err)
	}
	if loaded.IsExitNode || loaded.ExitNodeID != "" {
		t.Errorf("loaded node exit fields = is_exit_node %v exit_node_id %q, want false/empty", loaded.IsExitNode, loaded.ExitNodeID)
	}
}

func TestExitNodePromoteDemoteClearsClientReferences(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	org := mustOrg(t, s, "Exit Org", "exit-org", "")
	exitNode := mustNode(t, s, org.ID, "exit-node")
	client := mustNode(t, s, org.ID, "exit-client")

	loadedExit, err := s.GetNodeByID(ctx, exitNode.ID)
	if err != nil {
		t.Fatalf("GetNodeByID(exit): %v", err)
	}
	loadedExit.IsExitNode = true
	loadedExit.ExitNodeID = ""
	if err := s.UpdateNode(ctx, loadedExit); err != nil {
		t.Fatalf("promote exit node: %v", err)
	}
	reloadedExit, err := s.GetNodeByID(ctx, exitNode.ID)
	if err != nil {
		t.Fatalf("GetNodeByID(exit after promote): %v", err)
	}
	if !reloadedExit.IsExitNode || reloadedExit.ExitNodeID != "" {
		t.Fatalf("promoted exit node = %+v, want is_exit_node true and empty exit_node_id", reloadedExit)
	}

	loadedClient, err := s.GetNodeByID(ctx, client.ID)
	if err != nil {
		t.Fatalf("GetNodeByID(client): %v", err)
	}
	loadedClient.ExitNodeID = exitNode.ID
	if err := s.UpdateNode(ctx, loadedClient); err != nil {
		t.Fatalf("set client exit node: %v", err)
	}
	reloadedClient, err := s.GetNodeByID(ctx, client.ID)
	if err != nil {
		t.Fatalf("GetNodeByID(client after update): %v", err)
	}
	if reloadedClient.ExitNodeID != exitNode.ID {
		t.Fatalf("client exit_node_id = %q, want %q", reloadedClient.ExitNodeID, exitNode.ID)
	}

	// Demoting the exit node clears exit_node_id (to SQL NULL) on clients in
	// the same organization.
	reloadedExit.IsExitNode = false
	if err := s.UpdateNode(ctx, reloadedExit); err != nil {
		t.Fatalf("demote exit node: %v", err)
	}
	reloadedClient, err = s.GetNodeByID(ctx, client.ID)
	if err != nil {
		t.Fatalf("GetNodeByID(client after demote): %v", err)
	}
	if reloadedClient.ExitNodeID != "" {
		t.Errorf("client exit_node_id = %q after demotion, want empty", reloadedClient.ExitNodeID)
	}
	var isNull int
	if err := s.DB().QueryRowContext(ctx, `SELECT exit_node_id IS NULL FROM nodes WHERE id = ?`, client.ID).Scan(&isNull); err != nil {
		t.Fatalf("query client exit_node_id null: %v", err)
	}
	if isNull != 1 {
		t.Errorf("client exit_node_id IS NULL = %d, want 1", isNull)
	}
}

func TestListActivePeersForNodeExitNodeMeshAndHubSpoke(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	org := mustOrg(t, s, "Exit Peers Org", "exit-peers-org", "")
	self := mustNode(t, s, org.ID, "exit-user")
	exitNode := mustNode(t, s, org.ID, "exit-target")
	other := mustNode(t, s, org.ID, "exit-other")
	hub := mustNode(t, s, org.ID, "exit-hub")

	update := func(nodeID string, mutate func(*Node)) *Node {
		t.Helper()
		n, err := s.GetNodeByID(ctx, nodeID)
		if err != nil {
			t.Fatalf("GetNodeByID(%s): %v", nodeID, err)
		}
		mutate(n)
		if err := s.UpdateNode(ctx, n); err != nil {
			t.Fatalf("UpdateNode(%s): %v", nodeID, err)
		}
		return n
	}
	update(exitNode.ID, func(n *Node) {
		n.IsExitNode = true
		n.ExitNodeID = ""
		n.AllowedIPs = []string{"10.9.0.0/24"}
	})
	update(other.ID, func(n *Node) {
		n.AllowedIPs = []string{"0.0.0.0/0", "10.8.0.0/24"}
	})
	update(self.ID, func(n *Node) {
		n.ExitNodeID = exitNode.ID
	})

	peerByID := func(peers []Node) map[string]Node {
		t.Helper()
		out := make(map[string]Node, len(peers))
		for _, p := range peers {
			out[p.ID] = p
		}
		return out
	}
	hasIP := func(allowed []string, want string) bool {
		for _, v := range allowed {
			if v == want {
				return true
			}
		}
		return false
	}

	// Mesh mode: the exit node is already a peer and receives 0.0.0.0/0; any
	// default route on another peer is stripped.
	meshPeers, err := s.ListActivePeersForNode(ctx, self.ID)
	if err != nil {
		t.Fatalf("ListActivePeersForNode mesh: %v", err)
	}
	meshByID := peerByID(meshPeers)
	ePeer, ok := meshByID[exitNode.ID]
	if !ok {
		t.Fatalf("mesh peers missing exit node: %+v", meshPeers)
	}
	if !hasIP(ePeer.AllowedIPs, "0.0.0.0/0") || !hasIP(ePeer.AllowedIPs, "10.9.0.0/24") {
		t.Errorf("mesh exit peer allowed_ips = %v, want 0.0.0.0/0 and 10.9.0.0/24", ePeer.AllowedIPs)
	}
	if oPeer, ok := meshByID[other.ID]; !ok {
		t.Errorf("mesh peers missing other node: %+v", meshPeers)
	} else if hasIP(oPeer.AllowedIPs, "0.0.0.0/0") || !hasIP(oPeer.AllowedIPs, "10.8.0.0/24") {
		t.Errorf("mesh other peer allowed_ips = %v, want 10.8.0.0/24 without default route", oPeer.AllowedIPs)
	}

	// Hub-spoke mode: pin self to a hub so the exit node is not part of the
	// normal peer list; it must still be appended with 0.0.0.0/0.
	if _, err := s.UpdateOrg(ctx, org.ID, org.Name, "hub-spoke"); err != nil {
		t.Fatalf("UpdateOrg hub-spoke: %v", err)
	}
	update(hub.ID, func(n *Node) { n.IsHub = true })
	update(self.ID, func(n *Node) { n.HubNodeID = hub.ID })

	hubSpokePeers, err := s.ListActivePeersForNode(ctx, self.ID)
	if err != nil {
		t.Fatalf("ListActivePeersForNode hub-spoke: %v", err)
	}
	hubSpokeByID := peerByID(hubSpokePeers)
	if _, ok := hubSpokeByID[hub.ID]; !ok {
		t.Errorf("hub-spoke peers missing pinned hub: %+v", hubSpokePeers)
	}
	ePeer, ok = hubSpokeByID[exitNode.ID]
	if !ok {
		t.Fatalf("hub-spoke peers missing exit node: %+v", hubSpokePeers)
	}
	if !hasIP(ePeer.AllowedIPs, "0.0.0.0/0") {
		t.Errorf("hub-spoke exit peer allowed_ips = %v, want 0.0.0.0/0", ePeer.AllowedIPs)
	}
	for _, p := range hubSpokePeers {
		if p.ID != exitNode.ID && hasIP(p.AllowedIPs, "0.0.0.0/0") {
			t.Errorf("peer %s has 0.0.0.0/0, only exit node may carry default route", p.ID)
		}
	}
}

func TestExitNodeSeesClientsInHubSpoke(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	org := mustOrg(t, s, "Exit Client Org", "exit-client-org", "")
	if _, err := s.UpdateOrg(ctx, org.ID, org.Name, "hub-spoke"); err != nil {
		t.Fatalf("UpdateOrg hub-spoke: %v", err)
	}
	hub := mustNode(t, s, org.ID, "exit-see-hub")
	exitNode := mustNode(t, s, org.ID, "exit-see-exit")
	clientPinned := mustNode(t, s, org.ID, "exit-see-client-pinned")
	clientUnpinned := mustNode(t, s, org.ID, "exit-see-client-unpinned")
	unrelated := mustNode(t, s, org.ID, "exit-see-unrelated")

	update := func(nodeID string, mutate func(*Node)) {
		t.Helper()
		n, err := s.GetNodeByID(ctx, nodeID)
		if err != nil {
			t.Fatalf("GetNodeByID(%s): %v", nodeID, err)
		}
		mutate(n)
		if err := s.UpdateNode(ctx, n); err != nil {
			t.Fatalf("UpdateNode(%s): %v", nodeID, err)
		}
	}
	update(hub.ID, func(n *Node) { n.IsHub = true })
	update(exitNode.ID, func(n *Node) {
		n.IsExitNode = true
		n.ExitNodeID = ""
	})
	update(clientPinned.ID, func(n *Node) {
		n.ExitNodeID = exitNode.ID
		n.HubNodeID = hub.ID
		n.AllowedIPs = []string{"10.40.0.0/24"}
	})
	update(clientUnpinned.ID, func(n *Node) { n.ExitNodeID = exitNode.ID })

	peers, err := s.ListActivePeersForNode(ctx, exitNode.ID)
	if err != nil {
		t.Fatalf("ListActivePeersForNode(exit): %v", err)
	}
	present := make(map[string]Node, len(peers))
	for _, p := range peers {
		present[p.ID] = p
	}
	if _, ok := present[hub.ID]; !ok {
		t.Errorf("exit node peers missing hub: %+v", peers)
	}
	if _, ok := present[clientPinned.ID]; !ok {
		t.Errorf("exit node peers missing pinned client: %+v", peers)
	}
	// No exact CIDR may be duplicated across peers.
	seenCIDR := make(map[string]string)
	for _, p := range peers {
		for _, cidr := range p.AllowedIPs {
			if prev, dup := seenCIDR[cidr]; dup {
				t.Errorf("CIDR %q duplicated on peers %s and %s", cidr, prev, p.ID)
			}
			seenCIDR[cidr] = p.ID
		}
	}
	if _, ok := seenCIDR["10.40.0.0/24"]; !ok {
		t.Errorf("client extra allowed_ips 10.40.0.0/24 missing from exit node peers: %+v", peers)
	}
	if _, ok := present[clientUnpinned.ID]; !ok {
		t.Errorf("exit node peers missing unpinned client: %+v", peers)
	}
	if _, ok := present[unrelated.ID]; ok {
		t.Errorf("exit node peers unexpectedly include unrelated node: %+v", peers)
	}
}
