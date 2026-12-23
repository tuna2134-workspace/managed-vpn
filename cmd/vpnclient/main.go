package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/tuna2134-workspace/managed-vpn/internal/vpn"
)

func usage() {
	fmt.Fprintf(os.Stderr, `Usage:
  vpnclient up --server <url> --auth-key <key> [--iface wg0] [--port 51820] [--relay-port 51821] [--endpoint host:port] [--stun host:port] [--direct-timeout 15s] [--state-dir /var/lib/managed-vpn] [--sync-interval 5s] [--dns] [--dns-addr host:port] [--dns-upstream ip[:port],...] [--exit-egress-iface <iface>]
  vpnclient down [--iface wg0]
  vpnclient status [--iface wg0] [--state-dir /var/lib/managed-vpn]
`)
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(value string) error {
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			*s = append(*s, part)
		}
	}
	return nil
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "up":
		err = runUp(os.Args[2:])
	case "down":
		err = runDown(os.Args[2:])
	case "status":
		err = runStatus(os.Args[2:])
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "vpnclient: %v\n", err)
		os.Exit(1)
	}
}

func runUp(args []string) error {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	var (
		serverURL       string
		authKey         string
		hostname        string
		iface           string
		port            int
		relayPort       int
		endpoint        string
		stunServers     stringSliceFlag
		directTimeout   time.Duration
		stateDir        string
		syncInterval    time.Duration
		dnsEnabled      bool
		dnsAddr         string
		dnsUpstream     string
		exitEgressIface string
	)
	fs.StringVar(&serverURL, "server", "", "control plane base URL")
	fs.StringVar(&authKey, "auth-key", "", "pre-auth key for node registration")
	fs.StringVar(&hostname, "hostname", "", "node hostname (defaults to system hostname)")
	fs.StringVar(&iface, "iface", vpn.DefaultInterface, "WireGuard interface name")
	fs.IntVar(&port, "port", vpn.DefaultListenPort, "WireGuard listen port")
	fs.IntVar(&relayPort, "relay-port", 0, "UDP port for Hub probe/relay server (defaults to listen port + 1)")
	fs.StringVar(&endpoint, "endpoint", "", "advertised endpoint host:port")
	fs.Var(&stunServers, "stun", "STUN/Probe server host:port (comma-separated or repeated)")
	fs.DurationVar(&directTimeout, "direct-timeout", vpn.DefaultDirectTimeout, "direct handshake timeout before relay fallback")
	fs.StringVar(&stateDir, "state-dir", vpn.DefaultStateDir, "state directory")
	fs.DurationVar(&syncInterval, "sync-interval", vpn.DefaultSyncInterval, "control plane sync interval")
	fs.BoolVar(&dnsEnabled, "dns", false, "explicitly enable the local DNS resolver")
	fs.StringVar(&dnsAddr, "dns-addr", "", "DNS resolver listen address (defaults to <mesh_ip>:53 when enabled)")
	fs.StringVar(&dnsUpstream, "dns-upstream", "", "comma-separated upstream DNS resolvers ip[:port]")
	fs.StringVar(&exitEgressIface, "exit-egress-iface", "", "WAN interface for Exit Node traffic (auto-detected if empty)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if serverURL == "" {
		return fmt.Errorf("--server is required")
	}
	if authKey == "" {
		return fmt.Errorf("--auth-key is required")
	}
	if relayPort <= 0 {
		relayPort = port + 1
	}
	var dnsResolvers []string
	if strings.TrimSpace(dnsUpstream) != "" {
		var err error
		dnsResolvers, err = vpn.NormalizeDNSResolvers(strings.Split(dnsUpstream, ","))
		if err != nil {
			return err
		}
	}

	cfg := vpn.DaemonConfig{
		ServerURL:       serverURL,
		AuthKey:         authKey,
		Hostname:        hostname,
		Interface:       iface,
		ListenPort:      port,
		RelayPort:       relayPort,
		Endpoint:        endpoint,
		STUNServers:     []string(stunServers),
		DirectTimeout:   directTimeout,
		StateDir:        stateDir,
		SyncInterval:    syncInterval,
		MTU:             vpn.DefaultMTU,
		DNSEnabled:      dnsEnabled,
		DNSAddr:         dnsAddr,
		DNSResolvers:    dnsResolvers,
		ExitEgressIface: exitEgressIface,
	}
	daemon := vpn.NewDaemon(
		cfg,
		vpn.NewNetlinkLinkManager(),
		vpn.NewWireGuardManager(),
		vpn.NewControlClient(serverURL),
	)
	daemon.ExitNode = vpn.NewNFTablesExitNodeManager()
	daemon.Logf = log.Printf

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := daemon.Start(ctx); err != nil {
		return err
	}
	return nil
}

func runDown(args []string) error {
	fs := flag.NewFlagSet("down", flag.ContinueOnError)
	iface := fs.String("iface", vpn.DefaultInterface, "WireGuard interface name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	links := vpn.NewNetlinkLinkManager()
	if err := links.DeleteLink(*iface); err != nil {
		return err
	}
	return nil
}

type statusOutput struct {
	Interface    string     `json:"interface"`
	State        *vpn.State `json:"state,omitempty"`
	TopologyMode string     `json:"topology_mode,omitempty"`
	IsHub        bool       `json:"is_hub"`
	IsExitNode   bool       `json:"is_exit_node"`
	ExitNodeID   string     `json:"exit_node_id"`
	Role         string     `json:"role,omitempty"`
	DNSEnabled   bool       `json:"dns_enabled"`
	DNSAddr      string     `json:"dns_addr"`
	DNSResolvers []string   `json:"dns_resolvers"`
	RxBytes      int64      `json:"rx_bytes"`
	TxBytes      int64      `json:"tx_bytes"`
	Error        string     `json:"error,omitempty"`
}

func runStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	iface := fs.String("iface", vpn.DefaultInterface, "WireGuard interface name")
	stateDir := fs.String("state-dir", vpn.DefaultStateDir, "state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}

	out := statusOutput{Interface: *iface, DNSResolvers: []string{}}
	st, err := vpn.LoadState(*stateDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if st != nil {
		// Never expose the secret node bearer token in status output.
		redacted := *st
		redacted.NodeToken = ""
		out.State = &redacted
		out.TopologyMode = st.TopologyMode
		out.IsHub = st.IsHub
		out.IsExitNode = st.IsExitNode
		out.ExitNodeID = st.ExitNodeID
		out.DNSEnabled = st.DNSEnabled
		out.DNSAddr = st.DNSAddr
		if st.DNSResolvers != nil {
			out.DNSResolvers = append([]string(nil), st.DNSResolvers...)
		}
		if st.TopologyMode == "hub-spoke" {
			if st.IsHub {
				out.Role = "hub"
			} else {
				out.Role = "spoke"
			}
		}
	}

	wg := vpn.NewWireGuardManager()
	defer wg.Close()
	rx, tx, statsErr := wg.DeviceStats(*iface)
	if statsErr != nil {
		out.Error = statsErr.Error()
	} else {
		out.RxBytes = rx
		out.TxBytes = tx
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
