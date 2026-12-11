// Package store keeps trust-on-first-use records: which public key we have
// seen for a peer id or a server address. Only public keys are recorded;
// nothing secret is ever written. With an empty path the store lives in
// memory only (--no-store).
package store

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Store is a name -> public key map, optionally backed by a file.
type Store struct {
	mu   sync.Mutex
	path string
	keys map[string][]byte
}

// Result of checking a key against the store.
type Result int

const (
	New      Result = iota // never seen: recorded now
	Match                  // same key as before
	Mismatch               // DIFFERENT key than before: possible impersonation
)

// Open loads path (if non-empty and present).
func Open(path string) (*Store, error) {
	s := &Store{path: path, keys: map[string][]byte{}}
	if path == "" {
		return s, nil
	}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 2 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		k, err := hex.DecodeString(fields[1])
		if err != nil {
			return nil, fmt.Errorf("%s: bad line %q", path, sc.Text())
		}
		s.keys[fields[0]] = k
	}
	return s, sc.Err()
}

// Check compares key with the record for name, recording it if new.
func (s *Store) Check(name string, key []byte) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.keys[name]
	if !ok {
		s.keys[name] = append([]byte(nil), key...)
		return New, s.save()
	}
	if bytes.Equal(old, key) {
		return Match, nil
	}
	return Mismatch, nil
}

// Peek reports what Check would return without recording anything.
func (s *Store) Peek(name string, key []byte) Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.keys[name]
	switch {
	case !ok:
		return New
	case bytes.Equal(old, key):
		return Match
	default:
		return Mismatch
	}
}

// Trust replaces the record for name.
func (s *Store) Trust(name string, key []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[name] = append([]byte(nil), key...)
	return s.save()
}

// Get returns the recorded key for name.
func (s *Store) Get(name string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, ok := s.keys[name]
	return k, ok
}

func (s *Store) save() error {
	if s.path == "" {
		return nil
	}
	names := make([]string, 0, len(s.keys))
	for n := range s.keys {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString("# acquiesce trust-on-first-use records (public keys only)\n")
	for _, n := range names {
		fmt.Fprintf(&b, "%s %s\n", n, hex.EncodeToString(s.keys[n]))
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
