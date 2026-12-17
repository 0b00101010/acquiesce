// Package e2e is the end-to-end layer between two users. The server relays
// these envelopes but cannot read or forge them.
//
// Flow (A starts a chat with B):
//
//	A -> B  req: sid, ephA, pubA, sig_A(req || sid || ephA || A || B)
//	B -> A  acc: sid, ephB, pubB, sig_B(acc || sid || ephA || ephB || B || A)
//
// Both sides then derive two directional keys from X25519(ephA, ephB) with
// HKDF and encrypt messages with ChaCha20-Poly1305 using a strictly
// increasing counter as the nonce. Ephemeral keys live only in memory for the
// life of the chat, which gives forward secrecy: a password leaked later does
// not decrypt traffic recorded earlier.
//
// pubA/pubB are identity keys. Callers must check them against what they
// already trust for that id (TOFU) before using a session.
package e2e

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"

	"github.com/0b00101010/acquiesce/internal/identity"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

// MaxText is the largest chat message, in bytes.
const MaxText = 4096

// MaxChunk is the largest piece of file data in one message. The data is
// base64-encoded three times on its way (inner JSON, envelope JSON, relay
// JSON), so this keeps a full chunk well under the 64 KiB transport frame.
const MaxChunk = 20 * 1024

// MaxName is the longest file name carried in a file header.
const MaxName = 255

// Envelope kinds.
const (
	KReq = "req"
	KAcc = "acc"
	KRej = "rej"
	KMsg = "msg"
)

// Envelope is what travels (as the opaque relay body) between two clients.
type Envelope struct {
	K     string `json:"k"`
	SID   []byte `json:"sid"`
	Eph   []byte `json:"eph,omitempty"`
	IDPub []byte `json:"idpub,omitempty"`
	Sig   []byte `json:"sig,omitempty"`
	N     uint64 `json:"n,omitempty"`
	CT    []byte `json:"ct,omitempty"`
}

// Marshal encodes an envelope.
func (e *Envelope) Marshal() []byte { b, _ := json.Marshal(e); return b }

// ParseEnvelope decodes an envelope and checks basic shape.
func ParseEnvelope(b []byte) (*Envelope, error) {
	var e Envelope
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, err
	}
	if len(e.SID) != 16 {
		return nil, errors.New("bad session id")
	}
	return &e, nil
}

// Inner kinds (encrypted payload of a msg envelope).
const (
	IText  = "text"
	IClose = "close"
	IFile  = "file"  // header of a file transfer: ID, Name, Size, Chunks, Sum
	IChunk = "chunk" // one piece of a file transfer: ID, Seq, Data
	IRead  = "read"  // read receipt: every message up to counter Upto was seen
)

// Inner is the decrypted content of a msg envelope.
type Inner struct {
	K    string `json:"k"`
	Text string `json:"text,omitempty"`

	// file transfers
	ID     string `json:"id,omitempty"`
	Name   string `json:"name,omitempty"`
	Size   int    `json:"size,omitempty"`
	Chunks int    `json:"chunks,omitempty"`
	Sum    []byte `json:"sum,omitempty"` // SHA-256 of the whole file
	Seq    int    `json:"seq,omitempty"`
	Data   []byte `json:"data,omitempty"`

	// read receipts
	Upto uint64 `json:"upto,omitempty"`
}

func (in *Inner) tooLarge() bool {
	return len(in.Text) > MaxText || len(in.Data) > MaxChunk || len(in.Name) > MaxName || len(in.ID) > 64
}

var (
	ErrBadSig    = errors.New("e2e: bad signature")
	ErrBadKey    = errors.New("e2e: malformed key")
	ErrReplay    = errors.New("e2e: replayed or reordered message")
	ErrDecrypt   = errors.New("e2e: message failed authentication")
	ErrTooLarge  = errors.New("e2e: message too large")
	ErrWrongKind = errors.New("e2e: unexpected envelope kind")
)

func reqTranscript(sid, ephA []byte, from, to string) []byte {
	return join("acquiesce/v1/e2e/req", sid, ephA, []byte(from), []byte(to))
}

func accTranscript(sid, ephA, ephB []byte, from, to string) []byte {
	return join("acquiesce/v1/e2e/acc", sid, ephA, ephB, []byte(from), []byte(to))
}

// join length-prefixes every field so different splits cannot collide.
func join(label string, parts ...[]byte) []byte {
	var buf bytes.Buffer
	buf.WriteString(label)
	for _, p := range parts {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(p)))
		buf.Write(l[:])
		buf.Write(p)
	}
	return buf.Bytes()
}

// Pending is an outgoing request waiting for the peer to accept.
type Pending struct {
	SID     []byte
	Peer    string
	me      *identity.Identity
	ephPriv []byte
	ephPub  []byte
}

func newEph() (priv, pub []byte, err error) {
	priv = make([]byte, 32)
	if _, err = io.ReadFull(rand.Reader, priv); err != nil {
		return nil, nil, err
	}
	pub, err = curve25519.X25519(priv, curve25519.Basepoint)
	return priv, pub, err
}

// NewRequest starts a chat with peer.
func NewRequest(me *identity.Identity, peer string) (*Pending, *Envelope, error) {
	sid := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, sid); err != nil {
		return nil, nil, err
	}
	priv, pub, err := newEph()
	if err != nil {
		return nil, nil, err
	}
	p := &Pending{SID: sid, Peer: peer, me: me, ephPriv: priv, ephPub: pub}
	env := &Envelope{K: KReq, SID: sid, Eph: pub, IDPub: me.Pub,
		Sig: me.Sign(reqTranscript(sid, pub, me.ID, peer))}
	return p, env, nil
}

// VerifyRequest checks that a req envelope from `from` addressed to `to` is
// signed by env.IDPub. It does not decide whether env.IDPub is trusted.
func VerifyRequest(env *Envelope, from, to string) error {
	if env.K != KReq {
		return ErrWrongKind
	}
	if len(env.Eph) != 32 || len(env.IDPub) != ed25519.PublicKeySize {
		return ErrBadKey
	}
	if !identity.Verify(env.IDPub, reqTranscript(env.SID, env.Eph, from, to), env.Sig) {
		return ErrBadSig
	}
	return nil
}

// Accept answers a verified req from `from`.
func Accept(me *identity.Identity, from string, req *Envelope) (*Session, *Envelope, error) {
	if err := VerifyRequest(req, from, me.ID); err != nil {
		return nil, nil, err
	}
	priv, pub, err := newEph()
	if err != nil {
		return nil, nil, err
	}
	s, err := derive(req.SID, from, req.IDPub, false, priv, req.Eph, pub, me)
	if err != nil {
		return nil, nil, err
	}
	env := &Envelope{K: KAcc, SID: req.SID, Eph: pub, IDPub: me.Pub,
		Sig: me.Sign(accTranscript(req.SID, req.Eph, pub, me.ID, from))}
	return s, env, nil
}

// Reject builds a rej envelope.
func Reject(sid []byte) *Envelope { return &Envelope{K: KRej, SID: sid} }

// Complete finishes an outgoing request with the peer's acc.
func (p *Pending) Complete(acc *Envelope) (*Session, error) {
	if acc.K != KAcc {
		return nil, ErrWrongKind
	}
	if !bytes.Equal(acc.SID, p.SID) {
		return nil, errors.New("e2e: session id mismatch")
	}
	if len(acc.Eph) != 32 || len(acc.IDPub) != ed25519.PublicKeySize {
		return nil, ErrBadKey
	}
	if !identity.Verify(acc.IDPub, accTranscript(p.SID, p.ephPub, acc.Eph, p.Peer, p.me.ID), acc.Sig) {
		return nil, ErrBadSig
	}
	return derive(p.SID, p.Peer, acc.IDPub, true, p.ephPriv, acc.Eph, p.ephPub, p.me)
}

// Session is an established end-to-end chat with one peer.
type Session struct {
	SID     []byte
	Peer    string
	PeerPub ed25519.PublicKey

	send, recv cipherKey
	sendDir    byte
	sendN      uint64
	recvN      uint64 // next acceptable counter
}

type cipherKey [32]byte

// derive computes directional keys. myEph{Priv,Pub} are ours; peerEph theirs.
func derive(sid []byte, peer string, peerPub []byte, initiator bool, myEphPriv, peerEph, myEphPub []byte, me *identity.Identity) (*Session, error) {
	shared, err := curve25519.X25519(myEphPriv, peerEph)
	if err != nil {
		return nil, ErrBadKey
	}
	ephA, ephB := myEphPub, peerEph
	pubA, pubB := []byte(me.Pub), peerPub
	idA, idB := me.ID, peer
	if !initiator {
		ephA, ephB = peerEph, myEphPub
		pubA, pubB = peerPub, me.Pub
		idA, idB = peer, me.ID
	}
	info := join("acquiesce/v1/e2e/keys", ephA, ephB, pubA, pubB, []byte(idA), []byte(idB))
	r := hkdf.New(sha256.New, shared, sid, info)
	var aToB, bToA cipherKey
	if _, err := io.ReadFull(r, aToB[:]); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(r, bToA[:]); err != nil {
		return nil, err
	}
	for i := range myEphPriv { // ephemeral secret no longer needed
		myEphPriv[i] = 0
	}
	s := &Session{SID: append([]byte(nil), sid...), Peer: peer, PeerPub: append(ed25519.PublicKey(nil), peerPub...)}
	if initiator {
		s.send, s.recv, s.sendDir = aToB, bToA, 'A'
	} else {
		s.send, s.recv, s.sendDir = bToA, aToB, 'B'
	}
	return s, nil
}

func nonce(n uint64) []byte {
	b := make([]byte, chacha20poly1305.NonceSize)
	binary.BigEndian.PutUint64(b[4:], n)
	return b
}

func ad(sid []byte, dir byte, n uint64) []byte {
	var nb [8]byte
	binary.BigEndian.PutUint64(nb[:], n)
	return join("acquiesce/v1/e2e/msg", sid, []byte{dir}, nb[:])
}

func otherDir(d byte) byte {
	if d == 'A' {
		return 'B'
	}
	return 'A'
}

// Seal encrypts an inner message for the peer.
func (s *Session) Seal(in Inner) (*Envelope, error) {
	if in.tooLarge() {
		return nil, ErrTooLarge
	}
	pt, _ := json.Marshal(in)
	aead, err := chacha20poly1305.New(s.send[:])
	if err != nil {
		return nil, err
	}
	n := s.sendN
	s.sendN++
	ct := aead.Seal(nil, nonce(n), pt, ad(s.SID, s.sendDir, n))
	return &Envelope{K: KMsg, SID: s.SID, N: n, CT: ct}, nil
}

// Sent is how many messages have been sealed on this session; every counter
// the peer can legitimately refer to is below it.
func (s *Session) Sent() uint64 { return s.sendN }

// Open decrypts a msg envelope from the peer, rejecting replays.
func (s *Session) Open(env *Envelope) (Inner, error) {
	var in Inner
	if env.K != KMsg {
		return in, ErrWrongKind
	}
	if env.N < s.recvN {
		return in, ErrReplay
	}
	aead, err := chacha20poly1305.New(s.recv[:])
	if err != nil {
		return in, err
	}
	pt, err := aead.Open(nil, nonce(env.N), env.CT, ad(s.SID, otherDir(s.sendDir), env.N))
	if err != nil {
		return in, ErrDecrypt
	}
	if err := json.Unmarshal(pt, &in); err != nil {
		return in, ErrDecrypt
	}
	if in.tooLarge() {
		return in, ErrTooLarge
	}
	s.recvN = env.N + 1
	return in, nil
}
