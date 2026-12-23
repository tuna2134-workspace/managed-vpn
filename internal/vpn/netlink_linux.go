package vpn

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"

	"github.com/vishvananda/netlink"
)

// NetlinkLinkManager implements LinkManager using Linux netlink.
type NetlinkLinkManager struct{}

// NewNetlinkLinkManager returns a LinkManager backed by the Linux kernel.
func NewNetlinkLinkManager() *NetlinkLinkManager {
	return &NetlinkLinkManager{}
}

func isLinkNotFound(err error) bool {
	if err == nil {
		return false
	}
	var nf netlink.LinkNotFoundError
	if errors.As(err, &nf) {
		return true
	}
	var nfp *netlink.LinkNotFoundError
	return errors.As(err, &nfp)
}

// EnsureWireGuardLink creates a WireGuard generic link if it does not exist.
func (m *NetlinkLinkManager) EnsureWireGuardLink(name string) error {
	if _, err := netlink.LinkByName(name); err == nil {
		return nil
	} else if !isLinkNotFound(err) {
		return fmt.Errorf("look up link %q: %w", name, err)
	}

	link := &netlink.GenericLink{
		LinkAttrs: netlink.LinkAttrs{Name: name},
		LinkType:  "wireguard",
	}
	if err := netlink.LinkAdd(link); err != nil && !isLinkNotFound(err) {
		// A concurrent creator may have raced us; if the link now exists, succeed.
		if _, getErr := netlink.LinkByName(name); getErr == nil {
			return nil
		}
		return fmt.Errorf("create wireguard link %q: %w", name, err)
	}
	return nil
}

// SetAddress replaces the address configured on the named link.
func (m *NetlinkLinkManager) SetAddress(name string, cidr string) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("look up link %q: %w", name, err)
	}
	addr, err := netlink.ParseAddr(cidr)
	if err != nil {
		return fmt.Errorf("parse address %q: %w", cidr, err)
	}
	if err := netlink.AddrReplace(link, addr); err != nil {
		return fmt.Errorf("set address %s on %q: %w", cidr, name, err)
	}
	return nil
}

// SetMTU sets the MTU of the named link.
func (m *NetlinkLinkManager) SetMTU(name string, mtu int) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("look up link %q: %w", name, err)
	}
	if err := netlink.LinkSetMTU(link, mtu); err != nil {
		return fmt.Errorf("set mtu %d on %q: %w", mtu, name, err)
	}
	return nil
}

// SetUp brings the named link up.
func (m *NetlinkLinkManager) SetUp(name string) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("look up link %q: %w", name, err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("set link %q up: %w", name, err)
	}
	return nil
}

func normalizeIPNet(ipn *net.IPNet) string {
	if ipn == nil {
		return ""
	}
	ones, bits := ipn.Mask.Size()
	if bits == 0 {
		return ipn.String()
	}
	masked := &net.IPNet{
		IP:   ipn.IP.Mask(ipn.Mask),
		Mask: net.CIDRMask(ones, bits),
	}
	return masked.String()
}

// ReconcileRoutes ensures a route via the named link exists for every CIDR and
// removes routes on that link whose destination is no longer desired.
// Directly connected subnet routes for addresses assigned to the link are kept.
func (m *NetlinkLinkManager) ReconcileRoutes(name string, cidrs []string) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("look up link %q: %w", name, err)
	}
	index := link.Attrs().Index

	desired := make(map[string]struct{}, len(cidrs))
	for _, raw := range cidrs {
		cidr := strings.TrimSpace(raw)
		if cidr == "" {
			continue
		}
		_, ipn, err := net.ParseCIDR(cidr)
		if err != nil {
			return fmt.Errorf("parse route cidr %q: %w", raw, err)
		}
		dst := &net.IPNet{IP: ipn.IP.Mask(ipn.Mask), Mask: ipn.Mask}
		key := normalizeIPNet(dst)
		desired[key] = struct{}{}
		if err := netlink.RouteReplace(&netlink.Route{
			LinkIndex: index,
			Dst:       dst,
		}); err != nil {
			return fmt.Errorf("replace route %s on %q: %w", cidr, name, err)
		}
	}

	// Keep routes that correspond to directly connected subnets configured as
	// addresses on this link (for example the node's own mesh IP /32 route).
	connected := make(map[string]struct{})
	if addrs, err := netlink.AddrList(link, netlink.FAMILY_ALL); err == nil {
		for _, addr := range addrs {
			if addr.IPNet != nil {
				connected[normalizeIPNet(addr.IPNet)] = struct{}{}
			}
		}
	}

	routes, err := netlink.RouteList(link, netlink.FAMILY_ALL)
	if err != nil {
		return fmt.Errorf("list routes on %q: %w", name, err)
	}
	for i := range routes {
		route := routes[i]
		if route.Dst == nil {
			continue
		}
		key := normalizeIPNet(route.Dst)
		if key == "" {
			continue
		}
		if _, ok := desired[key]; ok {
			continue
		}
		if _, ok := connected[key]; ok {
			continue
		}
		// Only skip true default routes (prefix length 0). Host routes such
		// as 0.0.0.0/1 installed for Exit Node traffic must be removed when
		// they are no longer desired.
		if ones, bits := route.Dst.Mask.Size(); bits > 0 && ones == 0 {
			continue
		}
		if route.Dst.IP != nil && (route.Dst.IP.IsMulticast() ||
			route.Dst.IP.IsLinkLocalUnicast()) {
			continue
		}
		if err := netlink.RouteDel(&route); err != nil && !errors.Is(err, syscall.ESRCH) {
			return fmt.Errorf("delete stale route %s on %q: %w", key, name, err)
		}
	}
	return nil
}

// EnableIPForwarding enables IPv4 forwarding via the kernel sysctl procfs
// interface so a Hub node can route traffic between WireGuard peers.
func (m *NetlinkLinkManager) EnableIPForwarding() error {
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0644); err != nil {
		return fmt.Errorf("enable ipv4 forwarding: %w", err)
	}
	return nil
}

// DeleteLink removes the named link, ignoring errors when it does not exist.
func (m *NetlinkLinkManager) DeleteLink(name string) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		if isLinkNotFound(err) {
			return nil
		}
		return fmt.Errorf("look up link %q: %w", name, err)
	}
	if err := netlink.LinkDel(link); err != nil && !isLinkNotFound(err) {
		if _, getErr := netlink.LinkByName(name); isLinkNotFound(getErr) {
			return nil
		}
		return fmt.Errorf("delete link %q: %w", name, err)
	}
	return nil
}
