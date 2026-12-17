package e2e

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/0b00101010/acquiesce/internal/wire"

	"github.com/0b00101010/acquiesce/internal/identity"
)

var cheap = identity.KDFParams{Time: 1, MemKiB: 1024, Threads: 1}

func ids(t *testing.T) (*identity.Identity, *identity.Identity, *identity.Identity) {
	t.Helper()
	a, _ := identity.DeriveWith("alice", "alice password!!", cheap)
	b, _ := identity.DeriveWith("bob", "bob password!!!!", cheap)
	m, _ := identity.DeriveWith("mallory", "mallory password", cheap)
	return a, b, m
}

func handshake(t *testing.T) (*Session, *Session) {
	a, b, _ := ids(t)
	p, req, err := NewRequest(a, "bob")
	if err != nil {
		t.Fatal(err)
	}
	sb, acc, err := Accept(b, "alice", req)
	if err != nil {
		t.Fatal(err)
	}
	sa, err := p.Complete(acc)
	if err != nil {
		t.Fatal(err)
	}
	return sa, sb
}

func TestRoundTrip(t *testing.T) {
	sa, sb := handshake(t)
	for i, txt := range []string{"hello", "world", "안녕"} {
		env, _ := sa.Seal(Inner{K: IText, Text: txt})
		in, err := sb.Open(env)
		if err != nil || in.Text != txt {
			t.Fatalf("a->b %d: %v %q", i, err, in.Text)
		}
		env, _ = sb.Seal(Inner{K: IText, Text: txt})
		if in, err := sa.Open(env); err != nil || in.Text != txt {
			t.Fatalf("b->a %d: %v", i, err)
		}
	}
}

func TestReplayAndTamperRejected(t *testing.T) {
	sa, sb := handshake(t)
	env, _ := sa.Seal(Inner{K: IText, Text: "pay 1"})
	if _, err := sb.Open(env); err != nil {
		t.Fatal(err)
	}
	if _, err := sb.Open(env); err != ErrReplay {
		t.Fatalf("replay: %v", err)
	}
	env, _ = sa.Seal(Inner{K: IText, Text: "pay 2"})
	env.CT[0] ^= 1
	if _, err := sb.Open(env); err != ErrDecrypt {
		t.Fatalf("tamper: %v", err)
	}
	// Reflecting our own message back must not decrypt.
	env, _ = sa.Seal(Inner{K: IText, Text: "reflect"})
	if _, err := sa.Open(env); err == nil {
		t.Fatal("reflected message accepted")
	}
}

func TestTooLarge(t *testing.T) {
	sa, _ := handshake(t)
	big := make([]byte, MaxText+1)
	if _, err := sa.Seal(Inner{K: IText, Text: string(big)}); err != ErrTooLarge {
		t.Fatal("oversized message accepted")
	}
}

func TestFullChunkFitsInOneFrame(t *testing.T) {
	sa, sb := handshake(t)
	data := bytes.Repeat([]byte{0xff}, MaxChunk)
	env, err := sa.Seal(Inner{K: IChunk, ID: strings.Repeat("f", 64), Seq: 1 << 30, Data: data})
	if err != nil {
		t.Fatal(err)
	}
	relayed := &wire.Msg{T: wire.TRecv, From: strings.Repeat("x", 32), FromPub: make([]byte, 32), Body: env.Marshal()}
	b, _ := json.Marshal(relayed)
	if len(b)+16 > wire.MaxFrame { // 16: Noise AEAD tag
		t.Fatalf("full chunk is %d bytes on the wire, frame limit %d", len(b)+16, wire.MaxFrame)
	}
	in, err := sb.Open(env)
	if err != nil || !bytes.Equal(in.Data, data) {
		t.Fatalf("chunk round trip: %v", err)
	}
	if _, err := sa.Seal(Inner{K: IChunk, Data: make([]byte, MaxChunk+1)}); err != ErrTooLarge {
		t.Fatal("oversized chunk accepted")
	}
}

// A relay that swaps in its own handshake keys (classic MITM) cannot produce
// a valid signature for the victim's identity; signing with its own identity
// exposes its own key, which the client then compares with TOFU.
func TestSubstitutedHandshakeRejected(t *testing.T) {
	a, b, m := ids(t)
	p, req, _ := NewRequest(a, "bob")

	// Mallory re-signs a request with her key but claims bob's: bad sig.
	forged := *req
	forged.IDPub = a.Pub
	_, freq, _ := NewRequest(m, "bob")
	forged.Eph = freq.Eph
	if err := VerifyRequest(&forged, "alice", "bob"); err != ErrBadSig {
		t.Fatalf("forged req: %v", err)
	}

	// Mallory answers alice's request herself, pretending to be bob.
	_, ephM, _ := newEph()
	sig := m.Sign(accTranscript(req.SID, p.ephPub, ephM, "bob", "alice"))
	acc := &Envelope{K: KAcc, SID: req.SID, Eph: ephM, IDPub: b.Pub, Sig: sig}
	if _, err := p.Complete(acc); err != ErrBadSig {
		t.Fatalf("acc claiming bob's key: %v", err)
	}
	// If she shows her own key instead, the session is bound to HER key,
	// which the client compares against the trusted key for "bob".
	acc.IDPub = m.Pub
	s, err := p.Complete(acc)
	if err != nil {
		t.Fatal(err)
	}
	if string(s.PeerPub) != string(m.Pub) {
		t.Fatal("session must expose the key that actually signed")
	}
	// Request redirected to someone other than its addressee fails.
	if _, _, err := Accept(m, "alice", req); err != ErrBadSig {
		// Accept verifies req addressed to m.ID; it was addressed to bob.
		t.Fatalf("redirected req accepted: %v", err)
	}
}
