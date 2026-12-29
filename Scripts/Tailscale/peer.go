// This file is overlaid on the pinned tailscale.com/tsnet package.
// A disappearing peer must never send a connection to the OS dialer.
package tsnet

import (
	"context"
	"errors"
	"net"
	"net/netip"
)

func (s *Server) KCSSHDialPeer(ctx context.Context, address string) (net.Conn, error) {
	dst, err := netip.ParseAddrPort(address)
	if err != nil || dst.Port() == 0 || dst.Addr().Zone() != "" {
		return nil, errors.New("invalid peer address")
	}
	if err := s.awaitRunning(ctx); err != nil {
		return nil, err
	}
	if !s.dialer.UseNetstackForIP(dst.Addr()) {
		return nil, errors.New("no peer")
	}
	return s.dialer.NetstackDialTCP(ctx, dst)
}
