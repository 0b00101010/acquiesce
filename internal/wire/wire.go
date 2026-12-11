// Package wire is the client<->server transport: a Noise NX handshake over
// TCP (server authenticated by its static key, which the client pins on first
// use) followed by length-prefixed, encrypted JSON frames.
//
// This layer hides metadata (who logs in, who talks to whom) from the network.
// Message *contents* are additionally end-to-end encrypted (package e2e), so
// the server itself only ever relays opaque bodies.
package wire

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"

	"github.com/flynn/noise"
	"golang.org/x/crypto/curve25519"
)

// MaxFrame is the largest encrypted frame accepted (Noise's own limit).
// A peer that announces anything larger is disconnected.
const MaxFrame = 65535

var suite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2b)

// ErrFrameTooLarge is returned when a frame exceeds MaxFrame.
var ErrFrameTooLarge = errors.New("frame too large")

// Conn is an established, encrypted connection.
type Conn struct {
	raw  net.Conn
	send *noise.CipherState
	recv *noise.CipherState
	wmu  sync.Mutex
	rmu  sync.Mutex

	// Binding is the Noise handshake hash; login signatures cover it so a
	// login cannot be replayed onto another connection.
	Binding []byte
	// PeerStatic is the server's static public key (client side only).
	PeerStatic []byte
}

func writeFrame(w io.Writer, b []byte) error {
	if len(b) > MaxFrame {
		return ErrFrameTooLarge
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(b)))
	if _, err := w.Write(append(hdr[:], b...)); err != nil {
		return err
	}
	return nil
}

func readFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > MaxFrame {
		return nil, ErrFrameTooLarge
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	return b, nil
}

// ClientHandshake runs the initiator side of Noise NX.
func ClientHandshake(c net.Conn) (*Conn, error) {
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: suite, Random: rand.Reader, Pattern: noise.HandshakeNX, Initiator: true,
	})
	if err != nil {
		return nil, err
	}
	m1, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, err
	}
	if err := writeFrame(c, m1); err != nil {
		return nil, err
	}
	m2, err := readFrame(c)
	if err != nil {
		return nil, err
	}
	_, csSend, csRecv, err := hs.ReadMessage(nil, m2)
	if err != nil {
		return nil, fmt.Errorf("handshake: %w", err)
	}
	return &Conn{raw: c, send: csSend, recv: csRecv, Binding: hs.ChannelBinding(), PeerStatic: hs.PeerStatic()}, nil
}

// ServerHandshake runs the responder side of Noise NX with the server's
// static key.
func ServerHandshake(c net.Conn, key noise.DHKey) (*Conn, error) {
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: suite, Random: rand.Reader, Pattern: noise.HandshakeNX, StaticKeypair: key,
	})
	if err != nil {
		return nil, err
	}
	m1, err := readFrame(c)
	if err != nil {
		return nil, err
	}
	if _, _, _, err := hs.ReadMessage(nil, m1); err != nil {
		return nil, fmt.Errorf("handshake: %w", err)
	}
	m2, csRecv, csSend, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, err
	}
	if err := writeFrame(c, m2); err != nil {
		return nil, err
	}
	return &Conn{raw: c, send: csSend, recv: csRecv, Binding: hs.ChannelBinding()}, nil
}

// Write encrypts and sends one message.
func (c *Conn) Write(m *Msg) error {
	pt, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(pt)+16 > MaxFrame {
		return ErrFrameTooLarge
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	ct, err := c.send.Encrypt(nil, nil, pt)
	if err != nil {
		return err
	}
	return writeFrame(c.raw, ct)
}

// Read receives and decrypts one message.
func (c *Conn) Read() (*Msg, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	ct, err := readFrame(c.raw)
	if err != nil {
		return nil, err
	}
	pt, err := c.recv.Decrypt(nil, nil, ct)
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}
	var m Msg
	if err := json.Unmarshal(pt, &m); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	return &m, nil
}

// Close closes the underlying connection.
func (c *Conn) Close() error { return c.raw.Close() }

// Raw exposes the underlying connection (deadlines).
func (c *Conn) Raw() net.Conn { return c.raw }

// Message types.
const (
	TChallenge = "challenge" // S->C: Challenge
	TLogin     = "login"     // C->S: ID, Pub, Sig
	TWelcome   = "welcome"   // S->C: login accepted
	TWho       = "who"       // S->C: Users (sent on login and on every join/leave)
	TSend      = "send"      // C->S: To, Body (opaque e2e envelope)
	TRecv      = "recv"      // S->C: From, FromPub, Body
	TError     = "error"     // S->C: Err (fatal during login, otherwise informational)
)

// User is an online user as reported by the server.
type User struct {
	ID  string `json:"id"`
	Pub []byte `json:"pub"`
}

// Msg is the single envelope type for every client<->server message.
type Msg struct {
	T         string `json:"t"`
	Challenge []byte `json:"challenge,omitempty"`
	ID        string `json:"id,omitempty"`
	Pub       []byte `json:"pub,omitempty"`
	Sig       []byte `json:"sig,omitempty"`
	To        string `json:"to,omitempty"`
	From      string `json:"from,omitempty"`
	FromPub   []byte `json:"from_pub,omitempty"`
	Body      []byte `json:"body,omitempty"`
	Users     []User `json:"users,omitempty"`
	Err       string `json:"err,omitempty"`
}

// LoginTranscript is what a client signs to log in.
func LoginTranscript(binding, challenge []byte, id string) []byte {
	b := []byte("acquiesce/v1/login\x00")
	b = append(b, binding...)
	b = append(b, challenge...)
	return append(b, id...)
}

// LoadOrCreateServerKey reads a server static key from path, creating it if
// it does not exist. The file is the server's identity (pinned by clients);
// it holds no user data.
func LoadOrCreateServerKey(path string) (noise.DHKey, bool, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		priv, err := hex.DecodeString(strings.TrimSpace(string(data)))
		if err != nil || len(priv) != 32 {
			return noise.DHKey{}, false, fmt.Errorf("%s: malformed server key", path)
		}
		pub, err := curve25519.X25519(priv, curve25519.Basepoint)
		if err != nil {
			return noise.DHKey{}, false, err
		}
		return noise.DHKey{Private: priv, Public: pub}, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return noise.DHKey{}, false, err
	}
	key, err := noise.DH25519.GenerateKeypair(rand.Reader)
	if err != nil {
		return noise.DHKey{}, false, err
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(key.Private)+"\n"), 0o600); err != nil {
		return noise.DHKey{}, false, err
	}
	return key, true, nil
}
