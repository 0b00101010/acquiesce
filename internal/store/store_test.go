package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPersistAndMismatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "known_peers")
	s, _ := Open(path)
	if r, err := s.Check("bob", []byte{1, 2}); r != New || err != nil {
		t.Fatal(r, err)
	}
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if s2.Peek("bob", []byte{1, 2}) != Match || s2.Peek("bob", []byte{9}) != Mismatch {
		t.Fatal("reloaded store wrong")
	}
	s2.Trust("bob", []byte{9})
	s3, _ := Open(path)
	if s3.Peek("bob", []byte{9}) != Match {
		t.Fatal("trust not persisted")
	}
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), "bob 09") {
		t.Fatalf("file: %s", b)
	}
}

func TestMemoryOnlyWritesNothing(t *testing.T) {
	dir := t.TempDir()
	wd, _ := os.Getwd()
	os.Chdir(dir)
	defer os.Chdir(wd)
	s, _ := Open("")
	s.Check("bob", []byte{1})
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatal("memory-only store wrote files")
	}
}
