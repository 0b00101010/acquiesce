// Package server is the relay. It authenticates users by a signature over a
// one-time challenge, keeps an in-memory list of who is online, and forwards
// opaque end-to-end envelopes. It stores nothing about users and cannot read
// message contents.
package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/0b00101010/acquiesce/internal/identity"
	"github.com/0b00101010/acquiesce/internal/wire"
	"github.com/flynn/noise"
)

// Server is a relay server.
type Server struct {
	Key          noise.DHKey
	Log          *log.Logger
	LoginTimeout time.Duration // handshake + login must finish within this
	RatePerSec   float64       // sustained relayed messages per second per client
	Burst        float64

	mu    sync.Mutex
	users map[string]*client
}

// New returns a server with the default limits.
func New(key noise.DHKey, logger *log.Logger) *Server {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	return &Server{Key: key, Log: logger, LoginTimeout: 10 * time.Second, RatePerSec: 20, Burst: 40,
		users: map[string]*client{}}
}

type client struct {
	id   string
	pub  ed25519.PublicKey
	conn *wire.Conn
	out  chan *wire.Msg
	done chan struct{}
	once sync.Once

	tokens float64
	last   time.Time
}

func (c *client) close() {
	c.once.Do(func() { close(c.done); c.conn.Close() })
}

// enqueue never blocks; a client too slow to drain its queue is dropped.
func (c *client) enqueue(m *wire.Msg) {
	select {
	case c.out <- m:
	case <-c.done:
	default:
		c.close()
	}
}

func (s *Server) allow(c *client) bool {
	now := time.Now()
	c.tokens += now.Sub(c.last).Seconds() * s.RatePerSec
	if c.tokens > s.Burst {
		c.tokens = s.Burst
	}
	c.last = now
	if c.tokens < 1 {
		return false
	}
	c.tokens--
	return true
}

// Serve accepts connections until l is closed.
func (s *Server) Serve(l net.Listener) error {
	for {
		conn, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.handle(conn)
	}
}

func (s *Server) login(raw net.Conn) (*client, error) {
	raw.SetDeadline(time.Now().Add(s.LoginTimeout))
	wc, err := wire.ServerHandshake(raw, s.Key)
	if err != nil {
		return nil, err
	}
	challenge := make([]byte, 32)
	if _, err := rand.Read(challenge); err != nil {
		return nil, err
	}
	if err := wc.Write(&wire.Msg{T: wire.TChallenge, Challenge: challenge}); err != nil {
		return nil, err
	}
	m, err := wc.Read()
	if err != nil {
		return nil, err
	}
	fail := func(msg string) (*client, error) {
		wc.Write(&wire.Msg{T: wire.TError, Err: msg})
		return nil, errors.New(msg)
	}
	if m.T != wire.TLogin {
		return fail("expected login")
	}
	if identity.ValidateID(m.ID) != nil || len(m.Pub) != ed25519.PublicKeySize {
		return fail("invalid id or key")
	}
	if !identity.Verify(m.Pub, wire.LoginTranscript(wc.Binding, challenge, m.ID), m.Sig) {
		return fail("login signature invalid")
	}
	c := &client{id: m.ID, pub: m.Pub, conn: wc, out: make(chan *wire.Msg, 256),
		done: make(chan struct{}), tokens: s.Burst, last: time.Now()}
	s.mu.Lock()
	if _, taken := s.users[m.ID]; taken {
		s.mu.Unlock()
		return fail("id already online")
	}
	s.users[m.ID] = c
	s.mu.Unlock()
	raw.SetDeadline(time.Time{})
	return c, nil
}

func (s *Server) handle(raw net.Conn) {
	c, err := s.login(raw)
	if err != nil {
		raw.Close()
		return
	}
	s.Log.Printf("login %s", identity.Tag(c.id, c.pub))
	go s.writer(c)
	c.enqueue(&wire.Msg{T: wire.TWelcome})
	s.broadcastWho()
	defer func() {
		c.close()
		s.mu.Lock()
		delete(s.users, c.id)
		s.mu.Unlock()
		s.Log.Printf("logout %s", identity.Tag(c.id, c.pub))
		s.broadcastWho()
	}()
	for {
		m, err := c.conn.Read()
		if err != nil {
			return
		}
		switch m.T {
		case wire.TSend:
			if !s.allow(c) {
				c.enqueue(&wire.Msg{T: wire.TError, Err: "rate limited: message dropped"})
				continue
			}
			s.mu.Lock()
			dst := s.users[m.To]
			s.mu.Unlock()
			if dst == nil {
				c.enqueue(&wire.Msg{T: wire.TError, To: m.To, Err: m.To + " is not online"})
				continue
			}
			dst.enqueue(&wire.Msg{T: wire.TRecv, From: c.id, FromPub: c.pub, Body: m.Body})
		default:
			c.enqueue(&wire.Msg{T: wire.TError, Err: "unknown message type"})
		}
	}
}

func (s *Server) writer(c *client) {
	for {
		select {
		case m := <-c.out:
			if err := c.conn.Write(m); err != nil {
				c.close()
				return
			}
		case <-c.done:
			return
		}
	}
}

func (s *Server) broadcastWho() {
	s.mu.Lock()
	users := make([]wire.User, 0, len(s.users))
	all := make([]*client, 0, len(s.users))
	for _, c := range s.users {
		users = append(users, wire.User{ID: c.id, Pub: c.pub})
		all = append(all, c)
	}
	s.mu.Unlock()
	sort.Slice(users, func(i, j int) bool { return users[i].ID < users[j].ID })
	for _, c := range all {
		c.enqueue(&wire.Msg{T: wire.TWho, Users: users})
	}
}
