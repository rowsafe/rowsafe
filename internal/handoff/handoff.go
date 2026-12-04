// Package handoff seals secrets from one Rowsafe agent to another, so the
// control plane that relays them never sees them in the clear.
//
// Each agent has a static X25519 key pair, generated on first start and
// kept in its state directory (0600). Its public key travels in every
// heartbeat; its fingerprint (Fingerprint) is what a person compares
// between the dashboard and `rowsafe-agent key` on the server before
// anything is sealed to it, so a control plane can't slip in its own key.
//
// A box is sealed with two Diffie-Hellman exchanges against the
// recipient's key: one from a fresh ephemeral key (forward secrecy for the
// sender) and one from the sender's static key (the recipient knows which
// agent sealed it). HKDF-SHA256 over both, salted with the three public
// keys, gives an AES-256-GCM key; the purpose and context are bound as
// associated data, so a box made for one standby can't be replayed as
// another's.
//
// Version 2 is post-quantum (hybrid): each agent also has a static
// ML-KEM-768 key pair (FIPS 203), saved next to the X25519 one
// ("<path>.mlkem", its 64-byte seed) and reported in heartbeats. The
// sender also encapsulates to the recipient's ML-KEM key, and the HKDF
// input is both X25519 secrets followed by the ML-KEM secret, salted with
// the three X25519 keys and the ML-KEM ciphertext. Opening needs the
// recipient's X25519 and ML-KEM private keys, so a recorded box stays
// secret while either holds. The fingerprint a person confirms stays the
// X25519 key's: the ML-KEM key adds secrecy, X25519 still proves who the
// recipient is. A recipient without an ML-KEM key (an older agent) gets a
// version 1 box.
package handoff

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rowsafe/rowsafe/protocol"
)

// Version is SealedBox.Version for the classic construction, VersionPQ
// for the post-quantum one.
const (
	Version   = 1
	VersionPQ = 2
)

// maxPlaintext bounds what a box carries (a CA bundle at most).
const maxPlaintext = 256 << 10

// KeyPair is an agent's static X25519 key pair, with its ML-KEM-768 key
// pair (nil only in tests that build one by hand).
type KeyPair struct {
	priv *ecdh.PrivateKey
	kem  *mlkem.DecapsulationKey768
}

// Generate makes a new key pair.
func Generate() (*KeyPair, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	kem, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return &KeyPair{priv: priv, kem: kem}, nil
}

// LoadOrCreate reads the key pair saved at path (and its ML-KEM key at
// path+".mlkem"), or creates and saves them (mode 0600; the directory must
// exist). A key saved before post-quantum handoffs gets its ML-KEM key
// added; the X25519 key, and so the fingerprint, stays. A file that isn't
// a key, or that others can read, is refused rather than replaced.
func LoadOrCreate(path string) (*KeyPair, error) {
	k, err := loadOrCreateX25519(path)
	if err != nil {
		return nil, err
	}
	seed, err := loadOrCreateFile(path+".mlkem", func() ([]byte, error) {
		kem, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, err
		}
		return kem.Bytes(), nil
	})
	if err != nil {
		return nil, err
	}
	if k.kem, err = mlkem.NewDecapsulationKey768(seed); err != nil {
		return nil, fmt.Errorf("%s.mlkem is not a Rowsafe agent key: %w", path, err)
	}
	return k, nil
}

// loadOrCreateFile reads a base64 key file (refusing one others can read)
// or writes a new one made by gen.
func loadOrCreateFile(path string, gen func() ([]byte, error)) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("%s is readable by others (mode %04o): it must be 0600", path, info.Mode().Perm())
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if err != nil {
			return nil, fmt.Errorf("%s is not a Rowsafe agent key: %w", path, err)
		}
		return raw, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	raw, err := gen()
	if err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".box-key-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return nil, err
	}
	if _, err := tmp.WriteString(base64.StdEncoding.EncodeToString(raw) + "\n"); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	// Link, not rename: if another process created the key meanwhile, keep
	// theirs.
	if err := os.Link(tmp.Name(), path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return loadOrCreateFile(path, gen)
		}
		return nil, err
	}
	return raw, nil
}

func loadOrCreateX25519(path string) (*KeyPair, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("%s is readable by others (mode %04o): it must be 0600", path, info.Mode().Perm())
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if err != nil {
			return nil, fmt.Errorf("%s is not a Rowsafe agent key: %w", path, err)
		}
		priv, err := ecdh.X25519().NewPrivateKey(raw)
		if err != nil {
			return nil, fmt.Errorf("%s is not a Rowsafe agent key: %w", path, err)
		}
		return &KeyPair{priv: priv}, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	k, err := Generate()
	if err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".box-key-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return nil, err
	}
	if _, err := tmp.WriteString(base64.StdEncoding.EncodeToString(k.priv.Bytes()) + "\n"); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	// Link, not rename: if another process created the key meanwhile, keep
	// theirs.
	if err := os.Link(tmp.Name(), path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return loadOrCreateX25519(path)
		}
		return nil, err
	}
	return k, nil
}

// PublicKey is the base64 public key.
func (k *KeyPair) PublicKey() string {
	return base64.StdEncoding.EncodeToString(k.priv.PublicKey().Bytes())
}

// KEMPublicKey is the base64 ML-KEM-768 encapsulation key ("" without one).
func (k *KeyPair) KEMPublicKey() string {
	if k.kem == nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(k.kem.EncapsulationKey().Bytes())
}

func parseKEMPublic(s string) (*mlkem.EncapsulationKey768, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(raw) != mlkem.EncapsulationKeySize768 {
		return nil, errors.New("invalid post-quantum key: not an ML-KEM-768 encapsulation key")
	}
	return mlkem.NewEncapsulationKey768(raw)
}

// Fingerprint is the key's fingerprint (protocol.KeyFingerprint).
func Fingerprint(publicKey string) (string, error) {
	if _, err := parsePublic(publicKey); err != nil {
		return "", err
	}
	return protocol.KeyFingerprint(publicKey)
}

// SameFingerprint compares fingerprints (protocol.SameFingerprint).
func SameFingerprint(a, b string) bool { return protocol.SameFingerprint(a, b) }

func parsePublic(s string) (*ecdh.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("invalid public key: %w", err)
	}
	pub, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid public key: %w", err)
	}
	return pub, nil
}

func aad(version int, purpose, context string) []byte {
	return []byte(fmt.Sprintf("rowsafe-handoff-v%d\x00", version) + purpose + "\x00" + context)
}

func deriveKey(version int, ikm []byte, eph, sender, recipient *ecdh.PublicKey, kct []byte, purpose string) ([]byte, error) {
	salt := make([]byte, 0, 96+len(kct))
	salt = append(salt, eph.Bytes()...)
	salt = append(salt, sender.Bytes()...)
	salt = append(salt, recipient.Bytes()...)
	salt = append(salt, kct...)
	return hkdf.Key(sha256.New, ikm, salt, fmt.Sprintf("rowsafe handoff v%d ", version)+purpose, 32)
}

// Seal encrypts plaintext for recipientKey, post-quantum when
// recipientKEMKey (the recipient's ML-KEM-768 key) isn't empty.
func Seal(sender *KeyPair, recipientKey, recipientKEMKey, purpose, context string, plaintext []byte) (protocol.SealedBox, error) {
	if purpose == "" || context == "" {
		return protocol.SealedBox{}, errors.New("a handoff needs a purpose and a context")
	}
	if len(plaintext) > maxPlaintext {
		return protocol.SealedBox{}, errors.New("handoff too large")
	}
	rpub, err := parsePublic(recipientKey)
	if err != nil {
		return protocol.SealedBox{}, err
	}
	if rpub.Equal(sender.priv.PublicKey()) {
		return protocol.SealedBox{}, errors.New("refusing to seal a handoff to this agent's own key")
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return protocol.SealedBox{}, err
	}
	s1, err := eph.ECDH(rpub)
	if err != nil {
		return protocol.SealedBox{}, err
	}
	s2, err := sender.priv.ECDH(rpub)
	if err != nil {
		return protocol.SealedBox{}, err
	}
	version, ikm := Version, append(s1, s2...)
	var kct []byte
	if strings.TrimSpace(recipientKEMKey) != "" {
		ek, err := parseKEMPublic(recipientKEMKey)
		if err != nil {
			return protocol.SealedBox{}, err
		}
		var kemShared []byte
		kemShared, kct = ek.Encapsulate()
		version, ikm = VersionPQ, append(ikm, kemShared...)
	}
	key, err := deriveKey(version, ikm, eph.PublicKey(), sender.priv.PublicKey(), rpub, kct, purpose)
	if err != nil {
		return protocol.SealedBox{}, err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return protocol.SealedBox{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return protocol.SealedBox{}, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, aad(version, purpose, context))
	enc := base64.StdEncoding.EncodeToString
	box := protocol.SealedBox{
		Version: version, Purpose: purpose, Context: context,
		SenderKey: sender.PublicKey(), RecipientKey: enc(rpub.Bytes()), EphemeralKey: enc(eph.PublicKey().Bytes()),
		Nonce: enc(nonce), Ciphertext: enc(ct),
	}
	if kct != nil {
		box.KEMCiphertext = enc(kct)
	}
	return box, nil
}

// Open decrypts a box sealed for this key pair. It checks the purpose,
// the context and, when senderKey isn't empty, that senderKey sealed it.
func Open(recipient *KeyPair, box protocol.SealedBox, purpose, context, senderKey string) ([]byte, error) {
	if box.Version != Version && box.Version != VersionPQ {
		return nil, fmt.Errorf("unsupported handoff version %d", box.Version)
	}
	if box.Purpose != purpose || box.Context != context {
		return nil, fmt.Errorf("this handoff was made for %q %q, not %q %q", box.Purpose, box.Context, purpose, context)
	}
	if box.RecipientKey != recipient.PublicKey() {
		return nil, errors.New("this handoff was sealed for another agent's key (was the agent's key replaced since?)")
	}
	spub, err := parsePublic(box.SenderKey)
	if err != nil {
		return nil, err
	}
	if senderKey != "" {
		want, err := parsePublic(senderKey)
		if err != nil {
			return nil, err
		}
		if !want.Equal(spub) {
			return nil, errors.New("this handoff wasn't sealed by the agent it claims to come from")
		}
	}
	epub, err := parsePublic(box.EphemeralKey)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.StdEncoding.DecodeString(box.Nonce)
	if err != nil {
		return nil, err
	}
	ct, err := base64.StdEncoding.DecodeString(box.Ciphertext)
	if err != nil {
		return nil, err
	}
	s1, err := recipient.priv.ECDH(epub)
	if err != nil {
		return nil, err
	}
	s2, err := recipient.priv.ECDH(spub)
	if err != nil {
		return nil, err
	}
	ikm := append(s1, s2...)
	var kct []byte
	if box.Version == VersionPQ {
		if recipient.kem == nil {
			return nil, errors.New("this handoff is post-quantum and this agent has no post-quantum key")
		}
		if kct, err = base64.StdEncoding.DecodeString(box.KEMCiphertext); err != nil || len(kct) != mlkem.CiphertextSize768 {
			return nil, errors.New("invalid handoff: bad post-quantum ciphertext")
		}
		kemShared, err := recipient.kem.Decapsulate(kct)
		if err != nil {
			return nil, errors.New("invalid handoff: bad post-quantum ciphertext")
		}
		ikm = append(ikm, kemShared...)
	}
	key, err := deriveKey(box.Version, ikm, epub, spub, recipient.priv.PublicKey(), kct, purpose)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, errors.New("invalid handoff nonce")
	}
	pt, err := gcm.Open(nil, nonce, ct, aad(box.Version, purpose, context))
	if err != nil {
		return nil, errors.New("the handoff can't be decrypted: it was changed, or sealed for another key")
	}
	return pt, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
