package client_test

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/0b00101010/acquiesce/internal/client"
)

// noisyPNG is an incompressible PNG of roughly w*h*3 bytes.
func noisyPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	r := rand.New(rand.NewPCG(1, 2))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, color.RGBA{uint8(r.Uint32()), uint8(r.Uint32()), uint8(r.Uint32()), 255})
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestImageTransfer(t *testing.T) {
	e := setup(t)
	alice := e.login("alice", "alice password 123", nil)
	bob := e.login("bob", "bob password 4567", nil)
	alice.ChunkInterval = time.Millisecond
	waitWho(t, alice, "bob")
	open(t, alice, bob)

	data := noisyPNG(t, 120, 120) // ~43 KB: three chunks
	f, err := client.NewImage("../../secret-plans.png", data)
	if err != nil {
		t.Fatal(err)
	}
	if f.Name != "secret-plans.png" || f.Mime != "image/png" {
		t.Fatalf("name %q mime %q", f.Name, f.Mime)
	}
	if _, err := alice.SendFile("bob", f); err != nil {
		t.Fatal(err)
	}
	start := waitFor(t, bob, client.EvFileStart, "alice")
	if start.File.Size != len(data) || start.File.Name != "secret-plans.png" {
		t.Fatalf("start %+v", start.File)
	}
	got := waitFor(t, bob, client.EvFile, "alice")
	if !bytes.Equal(got.File.Data, data) || got.File.Mime != "image/png" || got.File.Ext() != ".png" {
		t.Fatal("image corrupted in transit")
	}
	// Chat keeps working afterwards.
	alice.Send("bob", "did you get it")
	if ev := waitFor(t, bob, client.EvMessage, "alice"); ev.Text != "did you get it" {
		t.Fatalf("got %q", ev.Text)
	}
	wire := e.sniff.seen()
	if bytes.Contains(wire, []byte("secret-plans")) || bytes.Contains(wire, data[100:140]) {
		t.Fatal("image name or content visible on the wire")
	}
}

func TestNewImageRejects(t *testing.T) {
	if _, err := client.NewImage("a.png", []byte("#!/bin/sh\nrm -rf ~\n")); err == nil {
		t.Fatal("script accepted as an image")
	}
	if _, err := client.NewImage("a.png", nil); err == nil {
		t.Fatal("empty file accepted")
	}
	big := append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, client.MaxImage)...)
	if _, err := client.NewImage("a.png", big); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversized image: %v", err)
	}
}

func TestSafeName(t *testing.T) {
	for in, want := range map[string]string{
		"../../etc/passwd":       "passwd",
		`C:\Users\x\evil.png`:    "evil.png",
		"\x1b[31mred\x1b[0m.png": "[31mred[0m.png",
		"...":                    "image",
		"photo\u202egnp.exe":     "photognp.exe",
		"  .hidden.png ":         "hidden.png",
	} {
		if got := client.SafeName(in); got != want {
			t.Errorf("SafeName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestImageTransferAbortsWhenChatCloses(t *testing.T) {
	e := setup(t)
	alice := e.login("alice", "alice password 123", nil)
	bob := e.login("bob", "bob password 4567", nil)
	alice.ChunkInterval = 100 * time.Millisecond
	waitWho(t, alice, "bob")
	open(t, alice, bob)
	f, err := client.NewImage("big.png", noisyPNG(t, 200, 200))
	if err != nil {
		t.Fatal(err)
	}
	errc := make(chan error, 1)
	go func() { _, err := alice.SendFile("bob", f); errc <- err }()
	waitFor(t, bob, client.EvFileStart, "alice")
	bob.CloseChat("alice")
	select {
	case err := <-errc:
		if err == nil || !strings.Contains(err.Error(), "ended") {
			t.Fatalf("SendFile after close: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SendFile did not stop")
	}
}
