package vpn

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	dnsAnswerTTL       = 30
	dnsUpstreamTimeout = 2 * time.Second
	dnsMaxUDPSize      = 65535
)

// SanitizeDNSLabel converts s into a valid DNS label: lowercase ASCII
// [a-z0-9-], with other runes replaced by '-', leading/trailing '-' trimmed,
// and truncated to 63 characters.
func SanitizeDNSLabel(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	return out
}

// normalizeDNSDomain lowercases a DNS domain and strips surrounding dots.
func normalizeDNSDomain(domain string) string {
	domain = strings.ToLower(strings.TrimSpace(domain))
	domain = strings.Trim(domain, ".")
	return domain
}

// normalizeQueryName lowercases a query name and strips its trailing dot.
func normalizeQueryName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.TrimSuffix(name, ".")
	return name
}

// CollectInterfaceIPs enumerates active, non-loopback network interfaces and
// returns their usable IPv4 and IPv6 addresses keyed by interface name.
func CollectInterfaceIPs() map[string][]string {
	result := make(map[string][]string)
	ifaces, err := net.Interfaces()
	if err != nil {
		return result
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, aerr := iface.Addrs()
		if aerr != nil {
			continue
		}
		seen := make(map[string]struct{})
		var ips []string
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			default:
				continue
			}
			if ip == nil {
				continue
			}
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
				continue
			}
			var str string
			if v4 := ip.To4(); v4 != nil {
				str = v4.String()
			} else if ip.To16() != nil {
				str = ip.String()
			} else {
				continue
			}
			if _, ok := seen[str]; ok {
				continue
			}
			seen[str] = struct{}{}
			ips = append(ips, str)
		}
		if len(ips) == 0 {
			continue
		}
		sort.Strings(ips)
		result[iface.Name] = ips
	}
	return result
}

// NormalizeDNSResolvers trims entries, skips empty strings, normalizes bare IP
// addresses to ip:53, validates ip:port pairs with ports 1..65535, and
// deduplicates while preserving order.
func NormalizeDNSResolvers(list []string) ([]string, error) {
	out := make([]string, 0, len(list))
	seen := make(map[string]struct{}, len(list))
	for _, raw := range list {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		normalized, err := normalizeDNSResolverEntry(entry)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		out = append(out, normalized)
	}
	return out, nil
}

func normalizeDNSResolverEntry(entry string) (string, error) {
	if ip := net.ParseIP(entry); ip != nil {
		return net.JoinHostPort(ip.String(), "53"), nil
	}
	host, portStr, err := net.SplitHostPort(entry)
	if err != nil {
		return "", fmt.Errorf("invalid DNS resolver %q: %w", entry, err)
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return "", fmt.Errorf("invalid DNS resolver %q: host is not a valid IP address", entry)
	}
	if portStr == "" {
		return "", fmt.Errorf("invalid DNS resolver %q: missing port", entry)
	}
	for _, r := range portStr {
		if r < '0' || r > '9' {
			return "", fmt.Errorf("invalid DNS resolver %q: invalid port %q", entry, portStr)
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid DNS resolver %q: port must be 1..65535", entry)
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
}

// normalizeResolversBestEffort normalizes each valid resolver and silently
// drops invalid entries. It is used by DNSResolver.Update, which has no error
// return value.
func normalizeResolversBestEffort(list []string) []string {
	out := make([]string, 0, len(list))
	seen := make(map[string]struct{}, len(list))
	for _, raw := range list {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		normalized, err := normalizeDNSResolverEntry(entry)
		if err != nil {
			continue
		}
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		out = append(out, normalized)
	}
	return out
}

// DNSResolver is a small UDP DNS server that answers authoritative lookups for
// the managed zone and forwards other queries to upstream resolvers.
type DNSResolver struct {
	conn net.PacketConn

	mu        sync.RWMutex
	domain    string
	records   map[string][]net.IP
	upstreams []string

	closeOnce sync.Once
	closeErr  error
	closed    chan struct{}
	wg        sync.WaitGroup
}

// NewDNSResolver binds a UDP DNS server on listenAddr.
func NewDNSResolver(listenAddr, dnsDomain string, records []DNSNodeRecord, upstreams []string) (*DNSResolver, error) {
	conn, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen UDP DNS on %s: %w", listenAddr, err)
	}
	r := &DNSResolver{
		conn:   conn,
		closed: make(chan struct{}),
	}
	r.setLookup(dnsDomain, records, upstreams)
	r.wg.Add(1)
	go r.serve()
	return r, nil
}

// Addr returns the bound UDP address of the resolver.
func (r *DNSResolver) Addr() net.Addr {
	return r.conn.LocalAddr()
}

// Update replaces the managed domain, node records, and upstream resolvers
// atomically while the server is running.
func (r *DNSResolver) Update(dnsDomain string, records []DNSNodeRecord, upstreams []string) {
	r.setLookup(dnsDomain, records, upstreams)
}

func (r *DNSResolver) setLookup(dnsDomain string, records []DNSNodeRecord, upstreams []string) {
	domain := normalizeDNSDomain(dnsDomain)
	lookup := buildDNSLookup(domain, records)
	ups := normalizeResolversBestEffort(upstreams)
	r.mu.Lock()
	r.domain = domain
	r.records = lookup
	r.upstreams = ups
	r.mu.Unlock()
}

func buildDNSLookup(domain string, records []DNSNodeRecord) map[string][]net.IP {
	lookup := make(map[string][]net.IP)
	add := func(name string, ip net.IP) {
		if name == "" {
			return
		}
		existing, ok := lookup[name]
		if !ok {
			lookup[name] = nil
			existing = nil
		}
		if ip == nil {
			return
		}
		for _, have := range existing {
			if have.Equal(ip) {
				return
			}
		}
		lookup[name] = append(existing, ip)
	}

	for _, rec := range records {
		node := SanitizeDNSLabel(rec.Name)
		if node == "" {
			continue
		}
		meshIP := net.ParseIP(strings.TrimSpace(rec.MeshIP))
		add(node, meshIP)
		if domain != "" {
			add(node+"."+domain, meshIP)
		}

		ifNames := make([]string, 0, len(rec.InterfaceIPs))
		for ifname := range rec.InterfaceIPs {
			ifNames = append(ifNames, ifname)
		}
		sort.Strings(ifNames)
		for _, rawIface := range ifNames {
			iface := SanitizeDNSLabel(rawIface)
			if iface == "" {
				continue
			}
			shortName := iface + "." + node
			fullName := ""
			if domain != "" {
				fullName = shortName + "." + domain
			}
			add(shortName, nil)
			if fullName != "" {
				add(fullName, nil)
			}
			for _, rawIP := range rec.InterfaceIPs[rawIface] {
				ip := net.ParseIP(strings.TrimSpace(rawIP))
				add(shortName, ip)
				if fullName != "" {
					add(fullName, ip)
				}
			}
		}
	}
	return lookup
}

// Close stops the DNS server.
func (r *DNSResolver) Close() error {
	r.closeOnce.Do(func() {
		close(r.closed)
		r.closeErr = r.conn.Close()
		r.wg.Wait()
	})
	return r.closeErr
}

func (r *DNSResolver) serve() {
	defer r.wg.Done()
	buf := make([]byte, dnsMaxUDPSize)
	for {
		n, addr, err := r.conn.ReadFrom(buf)
		if err != nil {
			select {
			case <-r.closed:
				return
			default:
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		data := make([]byte, n)
		copy(data, buf[:n])
		go r.handleQuery(data, addr)
	}
}

func (r *DNSResolver) handleQuery(data []byte, clientAddr net.Addr) {
	var parser dnsmessage.Parser
	header, err := parser.Start(data)
	if err != nil {
		return
	}
	question, err := parser.Question()
	if err != nil {
		return
	}

	qname := normalizeQueryName(question.Name.String())

	r.mu.RLock()
	ips, exists := r.records[qname]
	domain := r.domain
	upstreams := append([]string(nil), r.upstreams...)
	r.mu.RUnlock()

	if exists {
		resp, berr := buildLocalDNSResponse(header, question, dnsmessage.RCodeSuccess, ips)
		if berr == nil {
			_, _ = r.conn.WriteTo(resp, clientAddr)
		}
		return
	}

	if domain != "" && (qname == domain || strings.HasSuffix(qname, "."+domain)) {
		resp, berr := buildLocalDNSResponse(header, question, dnsmessage.RCodeNameError, nil)
		if berr == nil {
			_, _ = r.conn.WriteTo(resp, clientAddr)
		}
		return
	}

	if len(upstreams) == 0 {
		resp, berr := buildDNSErrorResponse(header, question, dnsmessage.RCodeRefused)
		if berr == nil {
			_, _ = r.conn.WriteTo(resp, clientAddr)
		}
		return
	}

	selfAddr := r.Addr().String()
	for _, upstream := range upstreams {
		if upstream == selfAddr {
			continue
		}
		resp, ferr := forwardDNSQuery(data, upstream)
		if ferr == nil {
			_, _ = r.conn.WriteTo(resp, clientAddr)
			return
		}
	}

	resp, berr := buildDNSErrorResponse(header, question, dnsmessage.RCodeServerFailure)
	if berr == nil {
		_, _ = r.conn.WriteTo(resp, clientAddr)
	}
}

func buildLocalDNSResponse(qheader dnsmessage.Header, question dnsmessage.Question, rcode dnsmessage.RCode, ips []net.IP) ([]byte, error) {
	header := dnsmessage.Header{
		ID:                 qheader.ID,
		Response:           true,
		OpCode:             qheader.OpCode,
		Authoritative:      true,
		RecursionDesired:   qheader.RecursionDesired,
		RecursionAvailable: true,
		RCode:              rcode,
	}
	msg := dnsmessage.Message{
		Header:    header,
		Questions: []dnsmessage.Question{question},
	}
	if rcode == dnsmessage.RCodeSuccess {
		switch question.Type {
		case dnsmessage.TypeA:
			for _, ip := range ips {
				v4 := ip.To4()
				if v4 == nil {
					continue
				}
				var a [4]byte
				copy(a[:], v4)
				msg.Answers = append(msg.Answers, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{
						Name:  question.Name,
						Type:  dnsmessage.TypeA,
						Class: dnsmessage.ClassINET,
						TTL:   dnsAnswerTTL,
					},
					Body: &dnsmessage.AResource{A: a},
				})
			}
		case dnsmessage.TypeAAAA:
			for _, ip := range ips {
				if ip.To4() != nil {
					continue
				}
				v6 := ip.To16()
				if v6 == nil {
					continue
				}
				var aaaa [16]byte
				copy(aaaa[:], v6)
				msg.Answers = append(msg.Answers, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{
						Name:  question.Name,
						Type:  dnsmessage.TypeAAAA,
						Class: dnsmessage.ClassINET,
						TTL:   dnsAnswerTTL,
					},
					Body: &dnsmessage.AAAAResource{AAAA: aaaa},
				})
			}
		}
	}
	return msg.Pack()
}

func buildDNSErrorResponse(qheader dnsmessage.Header, question dnsmessage.Question, rcode dnsmessage.RCode) ([]byte, error) {
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 qheader.ID,
			Response:           true,
			OpCode:             qheader.OpCode,
			RecursionDesired:   qheader.RecursionDesired,
			RecursionAvailable: true,
			RCode:              rcode,
		},
		Questions: []dnsmessage.Question{question},
	}
	return msg.Pack()
}

func forwardDNSQuery(query []byte, upstream string) ([]byte, error) {
	conn, err := net.DialTimeout("udp", upstream, dnsUpstreamTimeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline := time.Now().Add(dnsUpstreamTimeout)
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, dnsMaxUDPSize)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	if n < 12 {
		return nil, fmt.Errorf("short DNS response from %s", upstream)
	}
	if len(query) >= 2 && (buf[0] != query[0] || buf[1] != query[1]) {
		return nil, fmt.Errorf("mismatched DNS transaction ID from %s", upstream)
	}
	resp := make([]byte, n)
	copy(resp, buf[:n])
	return resp, nil
}
