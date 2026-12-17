// Package client is the UI-independent chat engine: it connects and logs in,
// tracks who is online, runs the end-to-end handshake with each peer,
// enforces trust-on-first-use of peer keys, and reports everything as Events.
package client

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/0b00101010/acquiesce/internal/e2e"
	"github.com/0b00101010/acquiesce/internal/identity"
	"github.com/0b00101010/acquiesce/internal/store"
	"github.com/0b00101010/acquiesce/internal/wire"
)

// EventKind says what happened.
type EventKind int

const (
	EvWho          EventKind = iota // online list changed (Users)
	EvRequest                       // Peer asks to chat; answer with Accept/Reject
	EvOpened                        // E2E chat with Peer established
	EvMessage                       // Text from Peer (or from us, Outgoing=true)
	EvClosed                        // chat with Peer ended (Text = reason)
	EvRejected                      // Peer declined our request
	EvKeyMismatch                   // Peer's key differs from the trusted one: blocked until Trust
	EvInfo                          // informational / non-fatal error text
	EvDisconnected                  // connection to the server is gone (Text = reason)
	EvFileStart                     // Peer started sending an image (File without Data)
	EvFile                          // image from Peer fully received (File with Data)
	EvFileFailed                    // incoming image File.ID was abandoned (Text = reason)
	EvRead                          // Peer has read our messages up to and including Ref
)

// MsgRef names one message of one chat: the chat's session id and the
// message counter within it. Counters only grow, so "read up to N" covers
// every earlier message of the same session.
type MsgRef struct {
	Session string
	N       uint64
}

func refOf(s *e2e.Session, n uint64) MsgRef { return MsgRef{Session: hex.EncodeToString(s.SID), N: n} }

// Event is something for the UI to show.
type Event struct {
	Kind     EventKind
	Peer     string
	PeerPub  []byte
	Text     string
	Outgoing bool
	Users    []wire.User
	File     *File
	Ref      MsgRef // EvMessage, EvFileStart: the message; EvRead: read up to here
	At       time.Time
}

// ServerKeyError means the server's key differs from the one pinned earlier.
type ServerKeyError struct {
	Addr     string
	Old, New []byte
}

func (e *ServerKeyError) Error() string {
	return fmt.Sprintf("server key for %s CHANGED (was %s, now %s) - possible interception; refusing to connect",
		e.Addr, identity.Fingerprint(e.Old)[:16], identity.Fingerprint(e.New)[:16])
}

// Client is a logged-in connection.
type Client struct {
	Me        *identity.Identity
	ServerPub []byte
	// ServerFirstSeen is true when the server key was not pinned before.
	ServerFirstSeen bool
	// ChunkInterval is the pause between pieces of an outgoing image.
	ChunkInterval time.Duration

	conn   *wire.Conn
	peers  *store.Store
	events chan Event

	sendMu   sync.Mutex // keeps Seal order == wire order
	fileMu   sync.Mutex // one outgoing image at a time, so pacing holds
	mu       sync.Mutex
	online   map[string][]byte
	pending  map[string]*e2e.Pending  // outgoing requests
	incoming map[string]*e2e.Envelope // requests waiting for our answer
	sessions map[string]*e2e.Session
	blocked  map[string][]byte             // key mismatch: latest key seen, until Trust
	inbound  map[string]map[string]*inFile // peer -> transfer id -> image being received
	closed   bool
}

// Connect dials addr, authenticates the server against servers (TOFU), and
// logs in as me. peers holds trusted peer keys.
func Connect(addr string, me *identity.Identity, servers, peers *store.Store) (*Client, error) {
	raw, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return nil, err
	}
	raw.SetDeadline(time.Now().Add(15 * time.Second))
	c, err := login(raw, addr, me, servers, peers)
	if err != nil {
		raw.Close()
		return nil, err
	}
	raw.SetDeadline(time.Time{})
	go c.readLoop()
	return c, nil
}

func login(raw net.Conn, addr string, me *identity.Identity, servers, peers *store.Store) (*Client, error) {
	wc, err := wire.ClientHandshake(raw)
	if err != nil {
		return nil, err
	}
	res, err := servers.Check(addr, wc.PeerStatic)
	if err != nil {
		return nil, err
	}
	if res == store.Mismatch {
		old, _ := servers.Get(addr)
		return nil, &ServerKeyError{Addr: addr, Old: old, New: wc.PeerStatic}
	}
	m, err := wc.Read()
	if err != nil {
		return nil, err
	}
	if m.T != wire.TChallenge || len(m.Challenge) != 32 {
		return nil, errors.New("server did not send a login challenge")
	}
	sig := me.Sign(wire.LoginTranscript(wc.Binding, m.Challenge, me.ID))
	if err := wc.Write(&wire.Msg{T: wire.TLogin, ID: me.ID, Pub: me.Pub, Sig: sig}); err != nil {
		return nil, err
	}
	m, err = wc.Read()
	if err != nil {
		return nil, err
	}
	if m.T == wire.TError {
		return nil, fmt.Errorf("login refused: %s", m.Err)
	}
	if m.T != wire.TWelcome {
		return nil, errors.New("unexpected reply to login")
	}
	return &Client{
		Me: me, ServerPub: wc.PeerStatic, ServerFirstSeen: res == store.New,
		conn: wc, peers: peers, events: make(chan Event, 256),
		online: map[string][]byte{}, pending: map[string]*e2e.Pending{},
		incoming: map[string]*e2e.Envelope{}, sessions: map[string]*e2e.Session{},
		blocked: map[string][]byte{}, inbound: map[string]map[string]*inFile{},
		ChunkInterval: DefaultChunkInterval,
	}, nil
}

// Events delivers everything that happens. It is closed after EvDisconnected.
func (c *Client) Events() <-chan Event { return c.events }

func (c *Client) emit(e Event) {
	e.At = time.Now()
	c.events <- e
}

// Close disconnects.
func (c *Client) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return c.conn.Close()
}

func (c *Client) readLoop() {
	defer close(c.events)
	for {
		m, err := c.conn.Read()
		if err != nil {
			c.mu.Lock()
			reason := "connection lost: " + err.Error()
			if c.closed {
				reason = "disconnected"
			}
			c.mu.Unlock()
			c.emit(Event{Kind: EvDisconnected, Text: reason})
			return
		}
		switch m.T {
		case wire.TWho:
			c.onWho(m.Users)
		case wire.TRecv:
			c.onRecv(m.From, m.FromPub, m.Body)
		case wire.TError:
			c.emit(Event{Kind: EvInfo, Peer: m.To, Text: "server: " + m.Err})
		}
	}
}

// checkKeyLocked blocks peer if pub differs from the trusted key.
// Returns false (and emits once) on mismatch. Caller holds c.mu.
func (c *Client) checkKeyLocked(peer string, pub []byte) (ok bool, ev *Event) {
	if old, isBlocked := c.blocked[peer]; isBlocked {
		if !bytes.Equal(old, pub) {
			c.blocked[peer] = append([]byte(nil), pub...)
		}
		return false, nil
	}
	if c.peers.Peek(peer, pub) == store.Mismatch {
		c.blocked[peer] = append([]byte(nil), pub...)
		c.dropPeerLocked(peer)
		trusted, _ := c.peers.Get(peer)
		return false, &Event{Kind: EvKeyMismatch, Peer: peer, PeerPub: pub,
			Text: fmt.Sprintf("KEY CHANGED for %s: trusted %s, now %s. Blocked. Verify with /fp %s, then /trust %s if legitimate.",
				peer, identity.ShortFP(trusted), identity.ShortFP(pub), peer, peer)}
	}
	return true, nil
}

func (c *Client) dropPeerLocked(peer string) {
	delete(c.pending, peer)
	delete(c.incoming, peer)
	delete(c.sessions, peer)
	delete(c.inbound, peer)
}

func (c *Client) onWho(users []wire.User) {
	var evs []Event
	c.mu.Lock()
	now := map[string][]byte{}
	for _, u := range users {
		now[u.ID] = u.Pub
		if u.ID == c.Me.ID {
			continue
		}
		if ok, ev := c.checkKeyLocked(u.ID, u.Pub); !ok && ev != nil {
			evs = append(evs, *ev)
		}
	}
	for peer := range c.online {
		if _, still := now[peer]; still {
			continue
		}
		if _, had := c.sessions[peer]; had {
			evs = append(evs, Event{Kind: EvClosed, Peer: peer, Text: peer + " went offline"})
		}
		c.dropPeerLocked(peer)
	}
	c.online = now
	c.mu.Unlock()
	c.emit(Event{Kind: EvWho, Users: users})
	for _, e := range evs {
		c.emit(e)
	}
}

func (c *Client) onRecv(from string, fromPub, body []byte) {
	env, err := e2e.ParseEnvelope(body)
	if err != nil {
		return
	}
	// Envelopes that carry an identity key must match the key the server
	// authenticated for this sender.
	if env.IDPub != nil && !bytes.Equal(env.IDPub, fromPub) {
		c.emit(Event{Kind: EvInfo, Peer: from, Text: "dropped envelope with inconsistent key from " + from})
		return
	}
	c.mu.Lock()
	ok, kev := c.checkKeyLocked(from, fromPub)
	if !ok {
		c.mu.Unlock()
		if kev != nil {
			c.emit(*kev)
		}
		return
	}
	var evs []Event
	var reply *e2e.Envelope
	switch env.K {
	case e2e.KReq:
		if e2e.VerifyRequest(env, from, c.Me.ID) != nil {
			break
		}
		if _, open := c.sessions[from]; open {
			// The peer restarted the chat (e.g. after reconnecting).
			delete(c.sessions, from)
			delete(c.inbound, from)
			evs = append(evs, Event{Kind: EvClosed, Peer: from, Text: from + " restarted the chat"})
		}
		if _, mine := c.pending[from]; mine {
			// Both sides asked at once: the larger id yields and accepts.
			if c.Me.ID < from {
				break
			}
			delete(c.pending, from)
			s, acc, err := c.acceptLocked(from, env)
			if err == nil {
				reply = acc
				evs = append(evs, Event{Kind: EvOpened, Peer: from, PeerPub: s.PeerPub})
			}
			break
		}
		c.incoming[from] = env
		evs = append(evs, Event{Kind: EvRequest, Peer: from, PeerPub: env.IDPub})
	case e2e.KAcc:
		p := c.pending[from]
		if p == nil || !bytes.Equal(p.SID, env.SID) {
			break
		}
		s, err := p.Complete(env)
		if err != nil {
			evs = append(evs, Event{Kind: EvInfo, Peer: from, Text: "handshake with " + from + " failed: " + err.Error()})
			break
		}
		delete(c.pending, from)
		if _, err := c.peers.Check(from, s.PeerPub); err != nil {
			evs = append(evs, Event{Kind: EvInfo, Text: "could not save peer key: " + err.Error()})
		}
		c.sessions[from] = s
		evs = append(evs, Event{Kind: EvOpened, Peer: from, PeerPub: s.PeerPub})
	case e2e.KRej:
		if p := c.pending[from]; p != nil && bytes.Equal(p.SID, env.SID) {
			delete(c.pending, from)
			evs = append(evs, Event{Kind: EvRejected, Peer: from})
		}
	case e2e.KMsg:
		s := c.sessions[from]
		if s == nil || !bytes.Equal(s.SID, env.SID) {
			break
		}
		in, err := s.Open(env)
		if err != nil {
			evs = append(evs, Event{Kind: EvInfo, Peer: from, Text: "dropped a message from " + from + ": " + err.Error()})
			break
		}
		switch in.K {
		case e2e.IText:
			evs = append(evs, Event{Kind: EvMessage, Peer: from, PeerPub: s.PeerPub, Text: in.Text, Ref: refOf(s, env.N)})
		case e2e.IFile, e2e.IChunk:
			fevs := c.onFileLocked(from, in)
			for i := range fevs {
				fevs[i].Ref = refOf(s, env.N)
			}
			evs = append(evs, fevs...)
		case e2e.IRead:
			if in.Upto < s.Sent() { // cannot have read what we never sent
				evs = append(evs, Event{Kind: EvRead, Peer: from, Ref: refOf(s, in.Upto)})
			}
		case e2e.IClose:
			delete(c.sessions, from)
			delete(c.inbound, from)
			evs = append(evs, Event{Kind: EvClosed, Peer: from, Text: from + " closed the chat"})
		}
	}
	c.mu.Unlock()
	if reply != nil {
		c.send(from, reply)
	}
	for _, e := range evs {
		c.emit(e)
	}
}

func (c *Client) acceptLocked(from string, req *e2e.Envelope) (*e2e.Session, *e2e.Envelope, error) {
	s, acc, err := e2e.Accept(c.Me, from, req)
	if err != nil {
		return nil, nil, err
	}
	if _, err := c.peers.Check(from, s.PeerPub); err != nil {
		return nil, nil, err
	}
	c.sessions[from] = s
	return s, acc, nil
}

func (c *Client) send(to string, env *e2e.Envelope) error {
	return c.conn.Write(&wire.Msg{T: wire.TSend, To: to, Body: env.Marshal()})
}

// Chat asks peer to start an end-to-end chat.
func (c *Client) Chat(peer string) error {
	if peer == c.Me.ID {
		return errors.New("cannot chat with yourself")
	}
	c.mu.Lock()
	pub, isOnline := c.online[peer]
	switch {
	case !isOnline:
		c.mu.Unlock()
		return fmt.Errorf("%s is not online", peer)
	case c.blocked[peer] != nil:
		c.mu.Unlock()
		return fmt.Errorf("%s is blocked: key changed (see /fp %s, /trust %s)", peer, peer, peer)
	case c.sessions[peer] != nil:
		c.mu.Unlock()
		return fmt.Errorf("already chatting with %s", peer)
	case c.incoming[peer] != nil:
		c.mu.Unlock()
		return c.Accept(peer)
	}
	if ok, _ := c.checkKeyLocked(peer, pub); !ok {
		c.mu.Unlock()
		return fmt.Errorf("%s is blocked: key changed", peer)
	}
	p, env, err := e2e.NewRequest(c.Me, peer)
	if err != nil {
		c.mu.Unlock()
		return err
	}
	c.pending[peer] = p
	c.mu.Unlock()
	return c.send(peer, env)
}

// Accept accepts peer's pending request.
func (c *Client) Accept(peer string) error {
	c.mu.Lock()
	req := c.incoming[peer]
	if req == nil {
		c.mu.Unlock()
		return fmt.Errorf("no chat request from %s", peer)
	}
	delete(c.incoming, peer)
	s, acc, err := c.acceptLocked(peer, req)
	c.mu.Unlock()
	if err != nil {
		return err
	}
	if err := c.send(peer, acc); err != nil {
		return err
	}
	c.emit(Event{Kind: EvOpened, Peer: peer, PeerPub: s.PeerPub})
	return nil
}

// Reject declines peer's pending request.
func (c *Client) Reject(peer string) error {
	c.mu.Lock()
	req := c.incoming[peer]
	delete(c.incoming, peer)
	c.mu.Unlock()
	if req == nil {
		return fmt.Errorf("no chat request from %s", peer)
	}
	return c.send(peer, e2e.Reject(req.SID))
}

// Send sends text to peer over the open chat.
func (c *Client) Send(peer, text string) error {
	_, err := c.SendText(peer, text)
	return err
}

// SendText sends text to peer and returns the message's reference, which a
// later EvRead from peer may cover.
func (c *Client) SendText(peer, text string) (MsgRef, error) {
	if len(text) > e2e.MaxText {
		return MsgRef{}, fmt.Errorf("message too long (max %d bytes)", e2e.MaxText)
	}
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	c.mu.Lock()
	s := c.sessions[peer]
	if s == nil {
		c.mu.Unlock()
		return MsgRef{}, fmt.Errorf("no open chat with %s (use /chat %s)", peer, peer)
	}
	env, err := s.Seal(e2e.Inner{K: e2e.IText, Text: text})
	c.mu.Unlock()
	if err != nil {
		return MsgRef{}, err
	}
	return refOf(s, env.N), c.send(peer, env)
}

// MarkRead tells peer that we have seen its messages up to and including
// ref. It does nothing if that chat is no longer the open one.
func (c *Client) MarkRead(peer string, ref MsgRef) error {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	c.mu.Lock()
	s := c.sessions[peer]
	if s == nil || hex.EncodeToString(s.SID) != ref.Session {
		c.mu.Unlock()
		return nil
	}
	env, err := s.Seal(e2e.Inner{K: e2e.IRead, Upto: ref.N})
	c.mu.Unlock()
	if err != nil {
		return err
	}
	return c.send(peer, env)
}

// CloseChat ends the chat with peer.
func (c *Client) CloseChat(peer string) error {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	c.mu.Lock()
	s := c.sessions[peer]
	delete(c.sessions, peer)
	delete(c.pending, peer)
	delete(c.inbound, peer)
	var env *e2e.Envelope
	var err error
	if s != nil {
		env, err = s.Seal(e2e.Inner{K: e2e.IClose})
	}
	c.mu.Unlock()
	if s == nil {
		return fmt.Errorf("no open chat with %s", peer)
	}
	if err != nil {
		return err
	}
	return c.send(peer, env)
}

// Trust accepts the latest key seen for a blocked peer.
func (c *Client) Trust(peer string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := c.blocked[peer]
	if key == nil {
		return fmt.Errorf("%s is not blocked", peer)
	}
	delete(c.blocked, peer)
	return c.peers.Trust(peer, key)
}

// PeerKey returns the key currently associated with peer (open chat, then
// online list) and whether it is the trusted one.
func (c *Client) PeerKey(peer string) (pub []byte, trusted bool, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.sessions[peer]; s != nil {
		return s.PeerPub, true, true
	}
	if k := c.blocked[peer]; k != nil {
		return k, false, true
	}
	if k := c.online[peer]; k != nil {
		return k, c.peers.Peek(peer, k) == store.Match, true
	}
	return nil, false, false
}

// HasSession reports whether an E2E chat with peer is open.
func (c *Client) HasSession(peer string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sessions[peer] != nil
}

// IsOnline reports whether id is in the latest online list.
func (c *Client) IsOnline(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.online[id]
	return ok
}
