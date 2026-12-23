package api

import (
	"context"
	"fmt"
	"net"
)

const (
	probeRequestType  = 0x01
	probeResponseType = 0x02
	probeHeaderLen    = 5
	probeNonceLen     = 8
	probeRequestLen   = probeHeaderLen + probeNonceLen
)

var probeMagic = []byte("MVPN")

// StartProbeServer listens on UDP addr and answers MVPN Probe Requests with
// the requester's observed UDP address. The listener is closed when ctx is
// cancelled.
func StartProbeServer(ctx context.Context, addr string) (net.Addr, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("probe server: resolve address %q: %w", addr, err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("probe server: listen %q: %w", addr, err)
	}
	bound := conn.LocalAddr()

	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	go func() {
		defer stop()
		buf := make([]byte, 2048)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n != probeRequestLen || string(buf[:4]) != string(probeMagic) || buf[4] != probeRequestType {
				continue
			}
			observed := from.String()
			if len(observed) > 255 {
				continue
			}
			resp := make([]byte, 0, probeHeaderLen+probeNonceLen+1+len(observed))
			resp = append(resp, probeMagic...)
			resp = append(resp, probeResponseType)
			resp = append(resp, buf[probeHeaderLen:probeRequestLen]...)
			resp = append(resp, byte(len(observed)))
			resp = append(resp, observed...)
			_, _ = conn.WriteToUDP(resp, from)
		}
	}()
	return bound, nil
}
