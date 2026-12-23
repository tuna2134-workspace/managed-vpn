package vpn

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	exitNodeTableName   = "managed_vpn_exit"
	exitNodeEgressHook  = "postrouting"
	exitNodeForwardHook = "forward"
	exitNodeIfNameSize  = 16 // IFNAMSIZ, including the trailing NUL
)

// NFTablesExitNodeManager implements ExitNodeManager using a dedicated
// nftables inet table so host firewall configuration outside the table is
// never modified.
type NFTablesExitNodeManager struct{}

// NewNFTablesExitNodeManager returns an ExitNodeManager backed by nftables.
func NewNFTablesExitNodeManager() *NFTablesExitNodeManager {
	return &NFTablesExitNodeManager{}
}

func ifnameBytes(name string) []byte {
	b := make([]byte, exitNodeIfNameSize)
	copy(b, name)
	return b
}

func validateExitNodeIface(label, name string) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("%s interface name is empty", label)
	}
	if len(name) >= exitNodeIfNameSize {
		return fmt.Errorf("%s interface name %q is too long", label, name)
	}
	return nil
}

// buildExitNodeRules builds the pure nftables expression slices for the Exit
// Node NAT masquerade rule and the two stateful forward rules.
func buildExitNodeRules(wgIface, egressIface, orgCIDR string) (natRule []expr.Any, forwardRules [][]expr.Any, err error) {
	if err := validateExitNodeIface("wireguard", wgIface); err != nil {
		return nil, nil, err
	}
	if err := validateExitNodeIface("egress", egressIface); err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(wgIface) == strings.TrimSpace(egressIface) {
		return nil, nil, fmt.Errorf("egress interface %q must differ from wireguard interface", egressIface)
	}
	orgCIDR = strings.TrimSpace(orgCIDR)
	_, ipnet, err := net.ParseCIDR(orgCIDR)
	if err != nil {
		return nil, nil, fmt.Errorf("parse org CIDR %q: %w", orgCIDR, err)
	}
	if ipnet.IP.To4() == nil {
		return nil, nil, fmt.Errorf("org CIDR %q is not IPv4", orgCIDR)
	}
	if len(ipnet.Mask) != net.IPv4len {
		return nil, nil, fmt.Errorf("org CIDR %q has invalid IPv4 mask length %d", orgCIDR, len(ipnet.Mask))
	}

	natRule = []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: ipnet.Mask, Xor: []byte{0, 0, 0, 0}},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ipnet.IP.To4()},
		&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifnameBytes(egressIface)},
		&expr.Masq{},
	}

	forwardRules = [][]expr.Any{
		{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifnameBytes(wgIface)},
			&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifnameBytes(egressIface)},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
		{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifnameBytes(egressIface)},
			&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifnameBytes(wgIface)},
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
	return natRule, forwardRules, nil
}

func detectDefaultEgressInterface(skipIface string) (string, error) {
	routes, err := netlink.RouteList(nil, netlink.FAMILY_V4)
	if err != nil {
		return "", fmt.Errorf("list IPv4 routes: %w", err)
	}
	for _, route := range routes {
		if route.Dst != nil {
			ones, bits := route.Dst.Mask.Size()
			if bits > 0 && ones != 0 {
				continue
			}
		}
		if route.LinkIndex == 0 {
			continue
		}
		link, err := netlink.LinkByIndex(route.LinkIndex)
		if err != nil {
			continue
		}
		name := link.Attrs().Name
		if name == "" || name == skipIface {
			continue
		}
		return name, nil
	}
	return "", fmt.Errorf("no default IPv4 route found")
}

func isTableNotFound(err error) bool {
	return errors.Is(err, syscall.ENOENT) || errors.Is(err, os.ErrNotExist)
}

func deleteExitNodeTable(conn *nftables.Conn) error {
	conn.DelTable(&nftables.Table{
		Family: nftables.TableFamilyINet,
		Name:   exitNodeTableName,
	})
	if err := conn.Flush(); err != nil && !isTableNotFound(err) {
		return err
	}
	return nil
}

// EnableExitNode creates the dedicated Exit Node nftables table, chains, and
// rules, replacing any previous table of the same name.
func (m *NFTablesExitNodeManager) EnableExitNode(wgIface, egressIface, orgCIDR string) error {
	if strings.TrimSpace(egressIface) == "" {
		detected, err := detectDefaultEgressInterface(wgIface)
		if err != nil {
			return fmt.Errorf("detect default egress interface: %w", err)
		}
		egressIface = detected
	}
	natRule, forwardRules, err := buildExitNodeRules(wgIface, egressIface, orgCIDR)
	if err != nil {
		return err
	}

	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("open nftables: %w", err)
	}

	// Atomically create (if missing) and flush the dedicated table in a single
	// nftables transaction so there is no gap where NAT rules are absent.
	table := conn.AddTable(&nftables.Table{
		Family: nftables.TableFamilyINet,
		Name:   exitNodeTableName,
	})
	conn.FlushTable(table)
	policy := nftables.ChainPolicyAccept
	natChain := conn.AddChain(&nftables.Chain{
		Name:     exitNodeEgressHook,
		Table:    table,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookPostrouting,
		Priority: nftables.ChainPriorityNATSource,
		Policy:   &policy,
	})
	forwardChain := conn.AddChain(&nftables.Chain{
		Name:     exitNodeForwardHook,
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookForward,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &policy,
	})
	conn.AddRule(&nftables.Rule{Table: table, Chain: natChain, Exprs: natRule})
	for _, exprs := range forwardRules {
		conn.AddRule(&nftables.Rule{Table: table, Chain: forwardChain, Exprs: exprs})
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("apply exit node nftables rules: %w", err)
	}
	return nil
}

// DisableExitNode removes the dedicated Exit Node nftables table, ignoring the
// case where it does not exist.
func (m *NFTablesExitNodeManager) DisableExitNode() error {
	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("open nftables: %w", err)
	}
	if err := deleteExitNodeTable(conn); err != nil {
		return fmt.Errorf("delete exit node nftables table: %w", err)
	}
	return nil
}
