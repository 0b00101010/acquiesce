// Package identity derives a user's long-term signing key from their id and
// password. Nothing is stored: the same id/password always yields the same
// key, and the public key *is* the user's identity.
package identity

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// MinPasswordLen is the minimum password length, in characters. The password
// is effectively the private key, and the public key is visible to the server
// and to peers, so a weak password can be brute-forced offline.
const MinPasswordLen = 12

// KDFParams are the Argon2id parameters used to stretch the password.
type KDFParams struct {
	Time    uint32
	MemKiB  uint32
	Threads uint8
}

// DefaultKDF is what real logins use: 64 MiB, 3 passes.
// Changing it changes every user's identity.
var DefaultKDF = KDFParams{Time: 3, MemKiB: 64 * 1024, Threads: 4}

var idPattern = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)

// ValidateID reports whether id is an acceptable user id.
func ValidateID(id string) error {
	if !idPattern.MatchString(id) {
		return errors.New("id must be 1-32 characters of a-z, 0-9, '_' or '-'")
	}
	return nil
}

// ValidatePassword enforces the password policy.
func ValidatePassword(pw string) error {
	if utf8.RuneCountInString(pw) < MinPasswordLen {
		return fmt.Errorf("password must be at least %d characters", MinPasswordLen)
	}
	return nil
}

// Identity is a logged-in user's key pair.
type Identity struct {
	ID   string
	Priv ed25519.PrivateKey
	Pub  ed25519.PublicKey
}

// Derive turns id and password into an Identity. It validates both and is
// deliberately slow (Argon2id).
func Derive(id, pw string) (*Identity, error) {
	return DeriveWith(id, pw, DefaultKDF)
}

// DeriveWith is Derive with explicit KDF parameters (tests use cheap ones).
func DeriveWith(id, pw string, p KDFParams) (*Identity, error) {
	if err := ValidateID(id); err != nil {
		return nil, err
	}
	if err := ValidatePassword(pw); err != nil {
		return nil, err
	}
	salt := sha256.Sum256([]byte("acquiesce/v1/identity:" + id))
	seed := argon2.IDKey([]byte(pw), salt[:], p.Time, p.MemKiB, p.Threads, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	return &Identity{ID: id, Priv: priv, Pub: priv.Public().(ed25519.PublicKey)}, nil
}

// Sign signs msg with the identity key.
func (i *Identity) Sign(msg []byte) []byte { return ed25519.Sign(i.Priv, msg) }

// Verify checks an identity signature.
func Verify(pub ed25519.PublicKey, msg, sig []byte) bool {
	return len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, msg, sig)
}

// Fingerprint is the full hex SHA-256 of a public key.
func Fingerprint(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// ShortFP is the 4-hex-character tag shown next to names (alice#3f9a).
// It is a visual aid only; it is NOT a security check.
func ShortFP(pub []byte) string { return Fingerprint(pub)[:4] }

// PrettyFP groups the full fingerprint for reading aloud / comparing.
func PrettyFP(pub []byte) string {
	fp := Fingerprint(pub)
	var parts []string
	for i := 0; i < len(fp); i += 4 {
		parts = append(parts, fp[i:i+4])
	}
	return strings.Join(parts, " ")
}

// Tag renders "id#abcd".
func Tag(id string, pub []byte) string { return id + "#" + ShortFP(pub) }
