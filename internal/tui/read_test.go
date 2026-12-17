package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/0b00101010/acquiesce/internal/client"
)

func TestReadMarkUnderLatestReadMessage(t *testing.T) {
	m := New(Config{})
	m.w, m.h, m.active = 80, 20, "bob"
	sid := "s1"
	for i, text := range []string{"one", "two", "three"} {
		m.add(line{peer: "bob", who: "alice", mine: true, text: text, ref: client.MsgRef{Session: sid, N: uint64(i)}})
	}
	m.add(line{peer: "bob", who: "alice", mine: true, text: "old chat", ref: client.MsgRef{Session: "s0", N: 0}})

	at := time.Date(2026, 1, 1, 11, 51, 0, 0, time.Local)
	m.onRead("bob", client.MsgRef{Session: sid, N: 1}, at)

	rows, _ := m.convRows()
	got := strings.Join(rows, "\n")
	if strings.Count(got, "read [11:51]") != 1 {
		t.Fatalf("want one read mark:\n%s", got)
	}
	two, mark, three := strings.Index(got, "two"), strings.Index(got, "read [11:51]"), strings.Index(got, "three")
	if !(two < mark && mark < three) {
		t.Fatalf("read mark not right under the last read message:\n%s", got)
	}
	if !m.lines[3].readAt.IsZero() {
		t.Fatal("a receipt from one chat marked a message of another")
	}
}
