// Isolated, single-use SSH peer for the embedded terminal tests. It has no
// shell, OS accounts, disk keys or port forwarding. Only loopback is bound.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Carry a nested SSH handshake entirely in memory. Never dial the supplied destination.
type channelConn struct {
	ssh.Channel
	parent net.Conn
}

func (c channelConn) LocalAddr() net.Addr                { return c.parent.LocalAddr() }
func (c channelConn) RemoteAddr() net.Addr               { return c.parent.RemoteAddr() }
func (c channelConn) SetDeadline(t time.Time) error      { return c.parent.SetDeadline(t) }
func (c channelConn) SetReadDeadline(t time.Time) error  { return c.parent.SetReadDeadline(t) }
func (c channelConn) SetWriteDeadline(t time.Time) error { return c.parent.SetWriteDeadline(t) }

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	host, err := ssh.NewSignerFromKey(private)
	if err != nil {
		return err
	}
	if len(os.Args) < 2 || len(os.Args) > 3 {
		return errors.New("expected test public key or password mode")
	}
	peer := os.Args[1]
	closeImmediately := false
	slowAuth := false
	reportRejection := false
	var mode string
	jump, deny := false, false
	if len(os.Args) == 3 {
		switch os.Args[2] {
		case "--interactive", "--interactive-reject", "--shell-ok", "--shell-error", "--shell-signal", "--shell-drop", "--shell-late-status", "--shell-logout":
			mode = os.Args[2]
		case "--exec-ok", "--exec-no-status", "--exec-signal", "--exec-volume", "--exec-retry", "--exec", "--exec-drop", "--socks", "--socks-auth", "--socks-reject", "--tunnel", "--tunnel-idle":
			mode = os.Args[2]
		case "--close-immediately":
			closeImmediately = true
		case "--socks-chain", "--jump", "--deny-jump", "--drop-jump", "--auth-jump":
			mode = os.Args[2]
			jump, deny = true, mode == "--deny-jump"
		case "--slow-auth":
			slowAuth = true
		case "--report-rejection":
			reportRejection = true
		default:
			return errors.New("unexpected option")
		}
	}
	invalid := errors.New("unexpected authentication")
	configFor := func(hostKey ssh.Signer, user, password string) *ssh.ServerConfig {
		config := &ssh.ServerConfig{MaxAuthTries: 1}
		if reportRejection {
			// With one attempt the Go server disconnects instead of sending
			// USERAUTH_FAILURE. Exercise both responses to a single request.
			config.MaxAuthTries = 2
		}
		if peer == "password" {
			config.PasswordCallback = func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
				if c.User() != user || !bytes.Equal(pass, []byte(password)) {
					return nil, invalid
				}
				return &ssh.Permissions{}, nil
			}
		} else {
			if mode == "--interactive" || mode == "--interactive-reject" {
				config.MaxAuthTries = 2
				config.BannerCallback = func(ssh.ConnMetadata) string { return "Fixture banner\r\n" }
				verify := func(_ ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
					answers, err := ask("Fixture", "Step one", []string{"Code:"}, []bool{false})
					if err != nil || len(answers) != 1 || answers[0] != "123456" {
						return nil, invalid
					}
					answers, err = ask("", "", []string{"First:", "Second:"}, []bool{true, false})
					if err != nil || len(answers) != 2 || answers[0] != "one" || answers[1] != "two" {
						return nil, invalid
					}
					if _, err := ask("", "Login notice", nil, nil); err != nil {
						return nil, err
					}
					return &ssh.Permissions{}, nil
				}
				// Advertise the same method after outright rejection to ensure
				// a client checks the partial success bit, not just the list.
				config.KeyboardInteractiveCallback = verify
				config.VerifiedPublicKeyCallback = func(ssh.ConnMetadata, ssh.PublicKey, *ssh.Permissions, string) (*ssh.Permissions, error) {
					if mode == "--interactive-reject" {
						return nil, invalid
					}
					return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{KeyboardInteractiveCallback: verify}}
				}
			}
			if reportRejection {
				config.VerifiedPublicKeyCallback = func(ssh.ConnMetadata, ssh.PublicKey, *ssh.Permissions, string) (*ssh.Permissions, error) {
					return nil, invalid
				}
			}
			config.PublicKeyCallback = func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
				if c.User() != user || base64.StdEncoding.EncodeToString(key.Marshal()) != peer {
					return nil, invalid
				}
				return &ssh.Permissions{}, nil
			}
		}
		config.AddHostKey(hostKey)
		return config
	}
	config := configFor(host, "fixture", "fixture-only")
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer listener.Close()
	listener.SetDeadline(time.Now().Add(15 * time.Second))
	var target *ssh.ServerConfig
	var trap *net.TCPListener
	if jump {
		// Detect any direct fallback on the advertised loopback destination.
		trap, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return err
		}
		defer trap.Close()
		go func() {
			if bypass, err := trap.Accept(); err == nil {
				bypass.Close()
				fmt.Println("DIRECT")
				os.Exit(2)
			}
		}()
		_, secret, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		targetHost, err := ssh.NewSignerFromKey(secret)
		if err != nil {
			return err
		}
		target = configFor(targetHost, "target", "target-only")
		fmt.Println(listener.Addr().(*net.TCPAddr).Port, ssh.FingerprintSHA256(host.PublicKey()), trap.Addr().(*net.TCPAddr).Port, ssh.FingerprintSHA256(targetHost.PublicKey()))
	} else {
		fmt.Println(listener.Addr().(*net.TCPAddr).Port, ssh.FingerprintSHA256(host.PublicKey()))
	}
	if mode == "--exec-retry" {
		if err := serve(listener, config, target, trap, "--exec", false, false, false, false, invalid); err != nil {
			return err
		}
	}
	return serve(listener, config, target, trap, mode, jump, deny, slowAuth, closeImmediately, invalid)
}

func serve(listener *net.TCPListener, config, target *ssh.ServerConfig, trap *net.TCPListener, mode string, jump, deny, slowAuth, closeImmediately bool, invalid error) error {
	socket, err := listener.Accept()
	if err != nil {
		return err
	}
	defer socket.Close()
	if jump && os.Args[2] == "--drop-jump" {
		socket.Close()
		time.Sleep(200 * time.Millisecond)
		fmt.Println("DROPPED")
		return nil
	}
	deadline := 20 * time.Second
	if slowAuth {
		deadline = 40 * time.Second
	}
	socket.SetDeadline(time.Now().Add(deadline))
	if mode == "--socks-chain" || mode == "--socks" || mode == "--socks-auth" || mode == "--socks-reject" {
		// This peer never dials a destination. After validating the CONNECT
		// request it speaks SSH on this same loopback connection.
		expect := func(want []byte) bool {
			buf := make([]byte, len(want))
			_, e := io.ReadFull(socket, buf)
			return e == nil && bytes.Equal(want, buf)
		}
		method := byte(0)
		if mode == "--socks-auth" {
			method = 2
		}
		if !expect([]byte{5, 1, method}) {
			return invalid
		}
		socket.Write([]byte{5, method})
		if method == 2 {
			if !expect([]byte{1, 1, 'a', 1, 'b'}) {
				return invalid
			}
			socket.Write([]byte{1, 0})
		}
		if !expect(append([]byte{5, 1, 0, 3, 15}, []byte("example.invalid\x00\x16")...)) {
			return invalid
		}
		status := byte(0)
		if mode == "--socks-reject" {
			status = 5
		}
		socket.Write([]byte{5, status, 0, 1, 0, 0, 0, 0, 0, 0})
		if status != 0 {
			return nil
		}
	}
	conn, channels, requests, err := ssh.NewServerConn(socket, config)
	if err != nil && jump && os.Args[2] == "--auth-jump" {
		time.Sleep(200 * time.Millisecond)
		fmt.Println("REJECTED")
		return nil
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	go ssh.DiscardRequests(requests)
	if mode == "--tunnel-idle" {
		// A server's ClientAliveInterval applies even without open channels.
		socket.SetDeadline(time.Now().Add(2 * time.Second))
		_, _, err := conn.SendRequest("keepalive@openssh.com", true, nil)
		return err
	}
	if mode == "--tunnel" {
		for request := range channels {
			var destination struct {
				Host       string
				Port       uint32
				Origin     string
				OriginPort uint32
			}
			if request.ChannelType() != "direct-tcpip" || ssh.Unmarshal(request.ExtraData(), &destination) != nil || destination.Host != "example.invalid" || destination.Port != 22 {
				request.Reject(ssh.Prohibited, "test destination only")
				continue
			}
			stream, events, err := request.Accept()
			if err != nil {
				return err
			}
			go ssh.DiscardRequests(events)
			go func(c ssh.Channel) {
				defer c.Close()
				io.Copy(c, c)
			}(stream)
		}
		return nil
	}
	next, ok := <-channels
	// The first and middle hops use the fixture account. The final hop
	// requires its separate host key and password.
	hops := 0
	if jump {
		hops = 1
	}
	if mode == "--socks-chain" {
		hops = 2
	}
	for remaining := hops; remaining > 0; remaining-- {
		name, nestedConfig := "127.0.0.1", target
		if remaining > 1 {
			name, nestedConfig = "localhost", config
		}
		var destination struct {
			Host       string
			Port       uint32
			Origin     string
			OriginPort uint32
		}
		if !ok || next.ChannelType() != "direct-tcpip" || ssh.Unmarshal(next.ExtraData(), &destination) != nil ||
			destination.Host != name || int(destination.Port) != trap.Addr().(*net.TCPAddr).Port {
			return invalid
		}
		if deny {
			if err := next.Reject(ssh.Prohibited, "disabled"); err != nil {
				return err
			}
			conn.Wait()
			time.Sleep(200 * time.Millisecond)
			fmt.Println("DENIED")
			return nil
		}
		link, events, err := next.Accept()
		if err != nil {
			return err
		}
		defer link.Close()
		go ssh.DiscardRequests(events)
		inner, nested, requests, err := ssh.NewServerConn(channelConn{link, socket}, nestedConfig)
		if err != nil {
			return err
		}
		defer inner.Close()
		go ssh.DiscardRequests(requests)
		conn = inner
		next, ok = <-nested
	}
	if !ok || next.ChannelType() != "session" {
		return invalid
	}
	channel, events, err := next.Accept()
	if err != nil {
		return err
	}
	pty, forwarded := false, false
	for event := range events {
		switch event.Type {
		case "auth-agent-req@openssh.com":
			forwarded = mode == "--interactive" && len(event.Payload) == 0
			event.Reply(forwarded, nil)
		case "exec":
			var cmd struct{ Line string }
			if jump || mode == "" || ssh.Unmarshal(event.Payload, &cmd) != nil || cmd.Line != "fixture-only" {
				return invalid
			}
			event.Reply(true, nil)
			channel.Write([]byte("test-output"))
			if mode == "--exec-drop" {
				socket.Close()
				return nil
			}
			channel.Stderr().Write([]byte("test-diagnostic"))
			status := uint32(0)
			if mode == "--exec" {
				status = 12
			}
			if mode == "--exec-volume" {
				payload := bytes.Repeat([]byte("x"), 32768)
				for i := 0; i < 40; i++ {
					if _, err := channel.Write(payload); err != nil {
						return err
					}
					if _, err := channel.Stderr().Write(payload); err != nil {
						return err
					}
				}
			}
			switch mode {
			case "--exec-signal":
				channel.SendRequest("exit-signal", false, ssh.Marshal(struct {
					Name              string
					Core              bool
					Message, Language string
				}{Name: "TERM"}))
			case "--exec-no-status":
				// The peer closes cleanly without reporting a process result.
			default:
				channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
			}
			channel.CloseWrite()
			channel.Close()
			conn.Wait()
			return nil
		case "pty-req":
			var t struct {
				Term       string
				W, H, X, Y uint32
				Modes      string
			}
			pty = ssh.Unmarshal(event.Payload, &t) == nil && t.Term == "xterm-256color" && t.W > 0 && t.H > 0
			event.Reply(pty, nil)
		case "shell":
			if !pty {
				return invalid
			}
			event.Reply(true, nil)
			if mode == "--interactive" {
				if !forwarded {
					return invalid
				}
				if err := secondLogin(conn); err != nil {
					return err
				}
			}
			if mode == "--shell-logout" {
				channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
				channel.Close()
				conn.Wait()
				return nil
			}
		case "window-change":
			var t struct{ W, H, X, Y uint32 }
			if ssh.Unmarshal(event.Payload, &t) != nil || t.W != 98 || t.H != 32 {
				return invalid
			}
			data := make([]byte, len("测试\r"))
			if _, err := io.ReadFull(channel, data); err != nil {
				return err
			}
			if _, err := channel.Write(append([]byte("ready:"), data...)); err != nil {
				return err
			}
			switch mode {
			case "--shell-drop":
				// Wait for the client to process the preceding SSH data packet.
				// Drop TCP without sending EOF, channel close or exit status.
				if _, err := channel.SendRequest("keepalive@openssh.com", true, nil); err != nil {
					return err
				}
				return socket.Close()
			case "--shell-ok", "--shell-error", "--shell-signal", "--shell-late-status":
				if mode == "--shell-late-status" {
					channel.CloseWrite()
					time.Sleep(75 * time.Millisecond)
				}
				if mode == "--shell-signal" {
					// Even a zero status must not hide a termination signal.
					channel.SendRequest("exit-signal", false, ssh.Marshal(struct {
						Name              string
						Core              bool
						Message, Language string
					}{Name: "TERM"}))
				}
				status := uint32(0)
				if mode == "--shell-error" {
					status = 12
				}
				channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
			}
			channel.Close()
			if closeImmediately {
				time.Sleep(50 * time.Millisecond)
				conn.Close()
				return nil
			}
			conn.Wait()
			return nil
		default:
			event.Reply(false, nil)
		}
	}
	return invalid
}

// Exercise an independent SSH client on the jump host. It has no disk keys,
// no local agent socket and no session-bind support. Both endpoints are local.
func secondLogin(jump *ssh.ServerConn) error {
	link, events, err := jump.OpenChannel("auth-agent@openssh.com", nil)
	if err != nil {
		return err
	}
	defer link.Close()
	go ssh.DiscardRequests(events)
	signers, err := agent.NewClient(link).Signers()
	if err != nil || len(signers) != 1 || base64.StdEncoding.EncodeToString(signers[0].PublicKey().Marshal()) != os.Args[1] {
		return fmt.Errorf("unexpected forwarded identities count=%d err=%v", len(signers), err)
	}
	_, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	host, err := ssh.NewSignerFromKey(secret)
	if err != nil {
		return err
	}
	config := &ssh.ServerConfig{MaxAuthTries: 1, PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if c.User() != "second" || base64.StdEncoding.EncodeToString(key.Marshal()) != os.Args[1] {
			return nil, errors.New("wrong second identity")
		}
		return &ssh.Permissions{}, nil
	}}
	config.AddHostKey(host)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	client, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	if err != nil {
		return err
	}
	defer client.Close()
	server, err := listener.Accept()
	if err != nil {
		return err
	}
	defer server.Close()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	server.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan error, 1)
	go func() {
		_, _, _, err := ssh.NewServerConn(server, config)
		done <- err
	}()
	cfg := &ssh.ClientConfig{User: "second", Auth: []ssh.AuthMethod{ssh.PublicKeys(signers...)}, HostKeyCallback: ssh.FixedHostKey(host.PublicKey())}
	if _, _, _, err := ssh.NewClientConn(client, listener.Addr().String(), cfg); err != nil {
		return err
	}
	return <-done
}
