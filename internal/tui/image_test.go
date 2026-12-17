package tui

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/0b00101010/acquiesce/internal/client"
)

func TestPastedImagePath(t *testing.T) {
	dir := t.TempDir()
	spaced := filepath.Join(dir, "my pic.PNG")
	os.WriteFile(spaced, []byte("x"), 0o600)
	notImg := filepath.Join(dir, "run.sh")
	os.WriteFile(notImg, []byte("x"), 0o600)

	cases := map[string]string{
		spaced:               spaced,
		"'" + spaced + "'":   spaced,
		`"` + spaced + `"`:   spaced,
		"  " + spaced + "\n": spaced,
		"file://" + filepath.ToSlash(strings.ReplaceAll(spaced, " ", "%20")): spaced,
		notImg:                         "",
		filepath.Join(dir, "gone.png"): "",
		dir:                            "",
		"hello world":                  "",
	}
	if runtime.GOOS != "windows" {
		cases[strings.ReplaceAll(spaced, " ", `\ `)] = spaced
	}
	for in, want := range cases {
		if got := pastedImagePath(in); got != want {
			t.Errorf("pastedImagePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTakeAttachments(t *testing.T) {
	m := New(Config{})
	f := &client.File{Name: "a.png", Size: 1, Data: []byte{1}}
	m.input.SetValue("look")
	m.input.CursorEnd()
	m.attach(f)
	m.attach(f)
	if got := m.input.Value(); got != "look [Image #1] [Image #2] " {
		t.Fatalf("input %q", got)
	}
	text, ns := m.takeAttachments(m.input.Value() + " and [Image #9]")
	if text != "look and [Image #9]" || len(ns) != 2 || ns[0] != 1 || ns[1] != 2 {
		t.Fatalf("got %q %v", text, ns)
	}
	if len(m.attached) != 0 {
		t.Fatal("attachments left over")
	}
	// An attachment whose placeholder was deleted is dropped.
	m.attach(f)
	if _, ns := m.takeAttachments("plain"); len(ns) != 0 || m.images[3] != nil {
		t.Fatal("deleted placeholder still sent")
	}
}

func TestWriteNewNeverOverwrites(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.png")
	os.WriteFile(p, []byte("old"), 0o600)
	got, err := writeNew(p, []byte("new"))
	if err != nil || filepath.Base(got) != "a (1).png" {
		t.Fatalf("%q %v", got, err)
	}
	if b, _ := os.ReadFile(p); string(b) != "old" {
		t.Fatal("existing file overwritten")
	}
}
