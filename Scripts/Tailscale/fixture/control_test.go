package fixture

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"
)

// Only the isolated test tailnet has a listener. No shell or host access.
func TestTailnet(t *testing.T) {
	netns.SetEnabled(false)
	ctl := &testcontrol.Server{
		DERPMap:        integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1"),
		DNSConfig:      &tailcfg.DNSConfig{Proxied: true},
		MagicDNSDomain: "fixture.ts.net", Logf: logger.Discard,
	}
	ctl.HTTPTestServer = httptest.NewUnstartedServer(ctl)
	ctl.HTTPTestServer.Start()
	defer ctl.HTTPTestServer.Close()
	node := &tsnet.Server{Dir: t.TempDir(), Hostname: "ssh-fixture", ControlURL: ctl.HTTPTestServer.URL, UserLogf: logger.Discard}
	defer node.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := node.Up(ctx); err != nil {
		t.Fatal(err)
	}
	ln, err := node.Listen("tcp", ":2222")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if c.User() == "fixture" && string(p) == "test-only" {
			return nil, nil
		}
		return nil, fmt.Errorf("invalid fixture input")
	}}
	config.AddHostKey(host)
	fmt.Println(ctl.HTTPTestServer.URL, ssh.FingerprintSHA256(host.PublicKey()))
	socket, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	socket.SetDeadline(time.Now().Add(15 * time.Second))
	conn, channels, requests, err := ssh.NewServerConn(socket, config)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	go ssh.DiscardRequests(requests)
	for channel := range channels {
		channel.Reject(ssh.Prohibited, "no commands")
	}
	// The client signs out *after* closing SSH. Keep the control server
	// alive through that request. The parent stops this process on teardown.
	time.Sleep(30 * time.Second)
}
