package identity

import (
	"bytes"
	"testing"
)

var cheap = KDFParams{Time: 1, MemKiB: 1024, Threads: 1}

func TestDeriveIsDeterministic(t *testing.T) {
	a, err := DeriveWith("alice", "correct horse battery", cheap)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := DeriveWith("alice", "correct horse battery", cheap)
	if !bytes.Equal(a.Pub, b.Pub) {
		t.Fatal("same id/password must give the same key")
	}
	c, _ := DeriveWith("alice", "correct horse batterz", cheap)
	d, _ := DeriveWith("alicf", "correct horse battery", cheap)
	if bytes.Equal(a.Pub, c.Pub) || bytes.Equal(a.Pub, d.Pub) {
		t.Fatal("different password or id must give a different key")
	}
}

func TestDefaultParamsDeterministic(t *testing.T) {
	a, err := Derive("bob", "a much longer password")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Derive("bob", "a much longer password")
	if !bytes.Equal(a.Pub, b.Pub) {
		t.Fatal("not deterministic")
	}
}

func TestValidation(t *testing.T) {
	if _, err := DeriveWith("alice", "short", cheap); err == nil {
		t.Error("short password accepted")
	}
	for _, id := range []string{"", "Alice", "al ice", "a/b", "abcdefghijklmnopqrstuvwxyz0123456"} {
		if _, err := DeriveWith(id, "long enough password", cheap); err == nil {
			t.Errorf("id %q accepted", id)
		}
	}
}

func TestSignVerify(t *testing.T) {
	a, _ := DeriveWith("alice", "long enough password", cheap)
	sig := a.Sign([]byte("hello"))
	if !Verify(a.Pub, []byte("hello"), sig) || Verify(a.Pub, []byte("hellp"), sig) {
		t.Fatal("signature check wrong")
	}
	if len(ShortFP(a.Pub)) != 4 || Tag("alice", a.Pub) != "alice#"+ShortFP(a.Pub) {
		t.Fatal("tag format")
	}
}
