// Built in the official libtailscale main package. Keep the OS descriptor
// bridge, but never call the general-purpose, potentially direct Dial.
package main

import "C"
import (
	"context"
	"time"
)

//export kcssh_dial_peer
func kcssh_dial_peer(sd C.int, address *C.char) C.int {
	s := getServer(sd)
	if s == nil || !s.started {
		return -1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	c, err := s.s.KCSSHDialPeer(ctx, C.GoString(address))
	if err != nil {
		return -1
	}
	var fd C.int
	if err := newConn(s, c, &fd); err != nil {
		c.Close()
		return -1
	}
	return fd
}

//export kcssh_logout
func kcssh_logout(sd C.int) C.int {
	s := getServer(sd)
	if s == nil {
		return -1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := s.s.LocalClient()
	if err != nil || client.Logout(ctx) != nil {
		return -1
	}
	return 0
}
