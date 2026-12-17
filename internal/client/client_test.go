package client_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0b00101010/acquiesce/internal/client"
	"github.com/0b00101010/acquiesce/internal/identity"
	"github.com/0b00101010/acquiesce/internal/server"
	"github.com/0b00101010/acquiesce/internal/store"
	"github.com/flynn/noise"
)

var cheap = identity.KDFParams{Time: 1, MemKiB: 1024, Threads: 1}

// sniffer is a TCP proxy that records every byte in both directions: what a
// network administrator on the path would see.
type sniffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *sniffer) record(dst io.Writer, src io.Reader) {
	b := make([]byte, 4096)
	for {
		n, err := src.Read(b)
		if n > 0 {
			s.mu.Lock()
			s.buf.Write(b[:n])
			s.mu.Unlock()
			if _, werr := dst.Write(b[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			if c, ok := dst.(*net.TCPConn); ok {
				c.CloseWrite()
			}
			return
		}
	}
}

func (s *sniffer) seen() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.buf.Bytes()...)
}

type env struct {
	t       *testing.T
	addr    string // clients dial this (through the sniffer)
	sniff   *sniffer
	srv     *server.Server
	servers map[string]*store.Store
}

func setup(t *testing.T) *env {
	t.Helper()
	key, err := noise.DH25519.GenerateKeypair(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv := server.New(key, nil)
	sl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(sl)
	t.Cleanup(func() { sl.Close() })

	sn := &sniffer{}
	pl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pl.Close() })
	go func() {
		for {
			c, err := pl.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", sl.Addr().String())
			if err != nil {
				c.Close()
				continue
			}
			go sn.record(up, c)
			go sn.record(c, up)
		}
	}()
	return &env{t: t, addr: pl.Addr().String(), sniff: sn, srv: srv, servers: map[string]*store.Store{}}
}

// login connects as id/pw; peers is the user's TOFU store (nil = fresh).
func (e *env) login(id, pw string, peers *store.Store) *client.Client {
	e.t.Helper()
	me, err := identity.DeriveWith(id, pw, cheap)
	if err != nil {
		e.t.Fatal(err)
	}
	if peers == nil {
		peers, _ = store.Open("")
	}
	servers, _ := store.Open("")
	c, err := client.Connect(e.addr, me, servers, peers)
	if err != nil {
		e.t.Fatalf("login %s: %v", id, err)
	}
	e.t.Cleanup(func() { c.Close() })
	waitFor(e.t, c, client.EvWho, "")
	return c
}

func waitFor(t *testing.T, c *client.Client, kind client.EventKind, peer string) client.Event {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case ev, ok := <-c.Events():
			if !ok {
				t.Fatalf("%s: event stream closed waiting for %v", c.Me.ID, kind)
			}
			if ev.Kind == kind && (peer == "" || ev.Peer == peer) {
				return ev
			}
		case <-timeout:
			t.Fatalf("%s: timed out waiting for event %v from %q", c.Me.ID, kind, peer)
		}
	}
}

// waitWho waits until c sees peer online.
func waitWho(t *testing.T, c *client.Client, peer string) {
	t.Helper()
	for !c.IsOnline(peer) {
		ev := waitFor(t, c, client.EvWho, "")
		for _, u := range ev.Users {
			if u.ID == peer {
				return
			}
		}
	}
}

func open(t *testing.T, a, b *client.Client) {
	t.Helper()
	if err := a.Chat(b.Me.ID); err != nil {
		t.Fatal(err)
	}
	waitFor(t, b, client.EvRequest, a.Me.ID)
	if err := b.Accept(a.Me.ID); err != nil {
		t.Fatal(err)
	}
	waitFor(t, a, client.EvOpened, b.Me.ID)
	waitFor(t, b, client.EvOpened, a.Me.ID)
}

func TestChatEndToEndAndNothingReadableOnTheWire(t *testing.T) {
	e := setup(t)
	alice := e.login("alicewonder", "alice password 123", nil)
	bob := e.login("bobbuilder", "bob password 4567", nil)
	waitWho(t, alice, "bobbuilder")

	open(t, alice, bob)

	secrets := []string{"the eagle lands at midnight", "비밀 메시지 입니다"}
	if err := alice.Send("bobbuilder", secrets[0]); err != nil {
		t.Fatal(err)
	}
	if ev := waitFor(t, bob, client.EvMessage, "alicewonder"); ev.Text != secrets[0] {
		t.Fatalf("bob got %q", ev.Text)
	}
	if err := bob.Send("alicewonder", secrets[1]); err != nil {
		t.Fatal(err)
	}
	if ev := waitFor(t, alice, client.EvMessage, "bobbuilder"); ev.Text != secrets[1] {
		t.Fatalf("alice got %q", ev.Text)
	}

	wire := e.sniff.seen()
	if len(wire) == 0 {
		t.Fatal("sniffer saw nothing")
	}
	for _, s := range append(secrets, "alicewonder", "bobbuilder", "eagle") {
		if bytes.Contains(wire, []byte(s)) {
			t.Errorf("%q visible on the wire", s)
		}
	}
	for _, pub := range [][]byte{alice.Me.Pub, bob.Me.Pub} {
		if bytes.Contains(wire, pub) {
			t.Error("identity key visible on the wire")
		}
	}

	if err := alice.CloseChat("bobbuilder"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, bob, client.EvClosed, "alicewonder")
	if err := bob.Send("alicewonder", "late"); err == nil {
		t.Fatal("send after close succeeded")
	}
}

func TestRejectAndOffline(t *testing.T) {
	e := setup(t)
	alice := e.login("alice", "alice password 123", nil)
	bob := e.login("bob", "bob password 4567", nil)
	waitWho(t, alice, "bob")

	alice.Chat("bob")
	waitFor(t, bob, client.EvRequest, "alice")
	bob.Reject("alice")
	waitFor(t, alice, client.EvRejected, "bob")

	open(t, alice, bob)
	bob.Close()
	waitFor(t, alice, client.EvClosed, "bob")
	if err := alice.Chat("bob"); err == nil {
		t.Fatal("chat with offline user succeeded")
	}
}

func TestSimultaneousRequests(t *testing.T) {
	e := setup(t)
	alice := e.login("alice", "alice password 123", nil)
	bob := e.login("bob", "bob password 4567", nil)
	waitWho(t, alice, "bob")
	waitWho(t, bob, "alice")
	alice.Chat("bob")
	bob.Chat("alice")
	waitFor(t, alice, client.EvOpened, "bob")
	waitFor(t, bob, client.EvOpened, "alice")
	if err := alice.Send("bob", "hi"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, bob, client.EvMessage, "alice")
}

func TestReadReceipts(t *testing.T) {
	e := setup(t)
	alice := e.login("alice", "alice password 123", nil)
	bob := e.login("bob", "bob password 4567", nil)
	waitWho(t, alice, "bob")
	open(t, alice, bob)

	first, err := alice.SendText("bob", "one")
	if err != nil {
		t.Fatal(err)
	}
	second, err := alice.SendText("bob", "two")
	if err != nil {
		t.Fatal(err)
	}
	if first.Session != second.Session || second.N <= first.N {
		t.Fatalf("refs %+v then %+v", first, second)
	}
	waitFor(t, bob, client.EvMessage, "alice")
	got := waitFor(t, bob, client.EvMessage, "alice")
	if got.Ref != second {
		t.Fatalf("bob saw %+v, alice sent %+v", got.Ref, second)
	}
	if err := bob.MarkRead("alice", got.Ref); err != nil {
		t.Fatal(err)
	}
	if ev := waitFor(t, alice, client.EvRead, "bob"); ev.Ref != second {
		t.Fatalf("read up to %+v, want %+v", ev.Ref, second)
	}

	// A receipt for an earlier chat is not sent into a new one.
	alice.CloseChat("bob")
	waitFor(t, bob, client.EvClosed, "alice")
	open(t, alice, bob)
	if err := bob.MarkRead("alice", got.Ref); err != nil {
		t.Fatal(err)
	}
	bob.Send("alice", "ping")
	waitFor(t, alice, client.EvMessage, "bob")
	select {
	case ev := <-alice.Events():
		if ev.Kind == client.EvRead {
			t.Fatalf("stale receipt delivered: %+v", ev.Ref)
		}
	default:
	}
}

// Someone logs in as "bob" with a different password (or a malicious server
// substitutes bob's key). Alice already trusts the real bob, so she must be
// warned and the impostor blocked until she explicitly trusts the new key.
func TestChangedPeerKeyIsBlocked(t *testing.T) {
	e := setup(t)
	alicePeers, _ := store.Open("")
	alice := e.login("alice", "alice password 123", alicePeers)
	bob := e.login("bob", "bob password 4567", nil)
	waitWho(t, alice, "bob")
	open(t, alice, bob)
	bob.Close()
	waitFor(t, alice, client.EvClosed, "bob")

	impostor := e.login("bob", "not bobs password", nil)
	ev := waitFor(t, alice, client.EvKeyMismatch, "bob")
	if !bytes.Equal(ev.PeerPub, impostor.Me.Pub) {
		t.Fatal("mismatch event should carry the new key")
	}
	if err := alice.Chat("bob"); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("chat with impostor allowed: %v", err)
	}
	waitWho(t, impostor, "alice")
	impostor.Chat("alice")
	// Alice must not see the request; give it time to arrive and be dropped.
	deadline := time.After(300 * time.Millisecond)
loop:
	for {
		select {
		case ev := <-alice.Events():
			if ev.Kind == client.EvRequest || ev.Kind == client.EvOpened {
				t.Fatal("request from impostor reached alice")
			}
		case <-deadline:
			break loop
		}
	}

	if err := alice.Trust("bob"); err != nil {
		t.Fatal(err)
	}
	// The impostor's earlier request is still pending on its side, so
	// alice's request completes via the simultaneous-request rule.
	if err := alice.Chat("bob"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, alice, client.EvOpened, "bob")
	waitFor(t, impostor, client.EvOpened, "alice")
}

func TestServerKeyPinned(t *testing.T) {
	e := setup(t)
	me, _ := identity.DeriveWith("alice", "alice password 123", cheap)
	servers, _ := store.Open("")
	peers, _ := store.Open("")
	servers.Trust(e.addr, bytes.Repeat([]byte{7}, 32))
	_, err := client.Connect(e.addr, me, servers, peers)
	var ske *client.ServerKeyError
	if !errors.As(err, &ske) {
		t.Fatalf("expected ServerKeyError, got %v", err)
	}
}

func TestDuplicateLoginRefused(t *testing.T) {
	e := setup(t)
	e.login("alice", "alice password 123", nil)
	me, _ := identity.DeriveWith("alice", "alice password 123", cheap)
	servers, _ := store.Open("")
	peers, _ := store.Open("")
	if _, err := client.Connect(e.addr, me, servers, peers); err == nil ||
		!strings.Contains(err.Error(), "already online") {
		t.Fatalf("duplicate login: %v", err)
	}
}

func TestRateLimit(t *testing.T) {
	e := setup(t)
	alice := e.login("alice", "alice password 123", nil)
	bob := e.login("bob", "bob password 4567", nil)
	waitWho(t, alice, "bob")
	open(t, alice, bob)
	for i := 0; i < 100; i++ {
		alice.Send("bob", "spam")
	}
	ev := waitFor(t, alice, client.EvInfo, "")
	if !strings.Contains(ev.Text, "rate limited") {
		t.Fatalf("expected rate limit notice, got %q", ev.Text)
	}
}
