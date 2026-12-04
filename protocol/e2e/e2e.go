// Package e2e seals small secrets end to end between a person's browser (or
// the rowsafe CLI) and a Rowsafe agent, so the control plane that relays
// them only ever sees ciphertext.
//
// The construction is what WebCrypto offers everywhere, so a browser can do
// either side without a library:
//
//   - key agreement: ECDH on P-256. The sender makes a fresh key pair for
//     every box; the recipient's public key is its raw uncompressed point
//     (65 bytes, as WebCrypto exportKey("raw") gives), base64.
//   - key derivation: HKDF-SHA256 over the ECDH shared secret (the 32-byte
//     x-coordinate, which is what WebCrypto deriveBits returns), with an
//     empty salt and the purpose label as info (e.g. "rowsafe-migrate-v1").
//   - encryption: AES-256-GCM, a random 96-bit nonce, 128-bit tag, with
//     caller-chosen associated data that binds the box to its context (e.g.
//     "source:mig_123"), so a box made for one thing can't be replayed as
//     another.
//
// feat/dbadmin uses the same parameters (info "rowsafe-dbadmin-v1").
//
// Post-quantum (AlgPQ): a recipient key may carry an ML-KEM-768
// encapsulation key after a dot ("<P-256>.<ML-KEM-768>", both base64). The
// sender then also encapsulates to it (FIPS 203), and the AES key is
// HKDF-SHA256 with ikm = ECDH secret || ML-KEM secret, salt = sender
// ephemeral key || recipient P-256 key || ML-KEM ciphertext, and info =
// the label + "+mlkem768". The box carries the ML-KEM ciphertext in KCT.
// Opening needs both private keys, so a box stays secret while either
// holds. Keys without the ML-KEM part give classic boxes.
package e2e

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
	"strings"
)

// Alg names the construction in a Box.
const Alg = "ECDH-P256+HKDF-SHA256+A256GCM"

// AlgPQ is the hybrid post-quantum construction.
const AlgPQ = "ECDH-P256+MLKEM768+HKDF-SHA256+A256GCM"

// MaxPlaintext bounds what a box carries (connection strings and passwords).
const MaxPlaintext = 64 << 10

// Box is a sealed message. Every field is base64 (standard encoding).
type Box struct {
	Alg string `json:"alg"`
	// EPK is the sender's ephemeral P-256 public key, raw uncompressed.
	EPK   string `json:"epk"`
	Nonce string `json:"nonce"`
	// CT is the ciphertext followed by the 16-byte GCM tag.
	CT string `json:"ct"`
	// KCT is the ML-KEM-768 ciphertext (AlgPQ only).
	KCT string `json:"kct,omitempty"`
}

// Key is a recipient's private key: P-256, and ML-KEM-768 unless it is a
// classic key (one saved before post-quantum boxes).
type Key struct {
	EC  *ecdh.PrivateKey
	KEM *mlkem.DecapsulationKey768
}

// Recipient is a parsed public key.
type Recipient struct {
	EC  *ecdh.PublicKey
	KEM *mlkem.EncapsulationKey768
}

// GenerateKey makes a key pair (P-256 and ML-KEM-768).
func GenerateKey() (*Key, error) {
	ec, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	kem, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return &Key{EC: ec, KEM: kem}, nil
}

// PublicKeyString is the key others seal to: "<P-256>.<ML-KEM-768>", or
// the P-256 part alone for a classic key.
func (k *Key) PublicKeyString() string {
	s := PublicKeyString(k.EC.PublicKey())
	if k.KEM != nil {
		s += "." + base64.StdEncoding.EncodeToString(k.KEM.EncapsulationKey().Bytes())
	}
	return s
}

// ClassicPublicKey is the P-256 part of a public key string, for parties
// that only know classic boxes.
func ClassicPublicKey(s string) string {
	ec, _, _ := strings.Cut(strings.TrimSpace(s), ".")
	return ec
}

// PostQuantum reports whether a public key string has the ML-KEM part.
func PostQuantum(s string) bool {
	r, err := ParsePublicKey(s)
	return err == nil && r.KEM != nil
}

// PublicKeyString is a public key as other parties expect it: the raw
// uncompressed point, base64.
func PublicKeyString(pub *ecdh.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub.Bytes())
}

// ParsePublicKey reads a public key string: a raw uncompressed P-256 point
// in base64 (standard or URL encoding, padded or not), optionally followed
// by "." and an ML-KEM-768 encapsulation key in base64.
func ParsePublicKey(s string) (Recipient, error) {
	ecPart, kemPart, pq := strings.Cut(strings.TrimSpace(s), ".")
	ec, err := parseP256(ecPart)
	if err != nil {
		return Recipient{}, err
	}
	r := Recipient{EC: ec}
	if pq {
		raw, err := decode(kemPart)
		if err != nil || len(raw) != mlkem.EncapsulationKeySize768 {
			return Recipient{}, errors.New("public key: the post-quantum part is not an ML-KEM-768 key")
		}
		if r.KEM, err = mlkem.NewEncapsulationKey768(raw); err != nil {
			return Recipient{}, fmt.Errorf("public key: not an ML-KEM-768 key: %w", err)
		}
	}
	return r, nil
}

func parseP256(s string) (*ecdh.PublicKey, error) {
	raw, err := decode(s)
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	pub, err := ecdh.P256().NewPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("public key: not a P-256 point: %w", err)
	}
	return pub, nil
}

// MarshalPrivateKey and ParsePrivateKey keep a private key on disk: base64
// of the 32-byte P-256 scalar followed by the 64-byte ML-KEM-768 seed (a
// classic key is the scalar alone).
func MarshalPrivateKey(k *Key) string {
	raw := append([]byte(nil), k.EC.Bytes()...)
	if k.KEM != nil {
		raw = append(raw, k.KEM.Bytes()...)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func ParsePrivateKey(s string) (*Key, error) {
	raw, err := decode(s)
	if err != nil {
		return nil, err
	}
	if len(raw) != 32 && len(raw) != 32+mlkem.SeedSize {
		return nil, errors.New("e2e: not a private key")
	}
	ec, err := ecdh.P256().NewPrivateKey(raw[:32])
	if err != nil {
		return nil, err
	}
	k := &Key{EC: ec}
	if len(raw) > 32 {
		if k.KEM, err = mlkem.NewDecapsulationKey768(raw[32:]); err != nil {
			return nil, err
		}
	}
	return k, nil
}

// Seal encrypts plaintext to recipient: a post-quantum box when it has an
// ML-KEM key, a classic one otherwise.
func Seal(recipient Recipient, info string, aad, plaintext []byte) (Box, error) {
	if len(plaintext) > MaxPlaintext {
		return Box{}, errors.New("e2e: message too large")
	}
	if recipient.EC == nil {
		return Box{}, errors.New("e2e: no recipient key")
	}
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return Box{}, err
	}
	box := Box{Alg: Alg, EPK: PublicKeyString(eph.PublicKey())}
	var gcm cipher.AEAD
	if recipient.KEM != nil {
		kemShared, kct := recipient.KEM.Encapsulate()
		box.Alg, box.KCT = AlgPQ, base64.StdEncoding.EncodeToString(kct)
		gcm, err = aeadPQ(eph, recipient.EC, eph.PublicKey(), kemShared, kct, info)
	} else {
		gcm, err = aead(eph, recipient.EC, info)
	}
	if err != nil {
		return Box{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return Box{}, err
	}
	box.Nonce = base64.StdEncoding.EncodeToString(nonce)
	box.CT = base64.StdEncoding.EncodeToString(gcm.Seal(nil, nonce, plaintext, aad))
	return box, nil
}

// Open decrypts a box sealed to k's public key with the same info and
// associated data.
func Open(k *Key, info string, aad []byte, b Box) ([]byte, error) {
	if b.Alg != Alg && b.Alg != AlgPQ {
		return nil, fmt.Errorf("e2e: unsupported algorithm %q", b.Alg)
	}
	if b.Alg == AlgPQ && k.KEM == nil {
		return nil, errors.New("e2e: this box is post-quantum and the key isn't")
	}
	epk, err := parseP256(b.EPK)
	if err != nil {
		return nil, err
	}
	nonce, err := decode(b.Nonce)
	if err != nil {
		return nil, fmt.Errorf("nonce: %w", err)
	}
	ct, err := decode(b.CT)
	if err != nil {
		return nil, fmt.Errorf("ciphertext: %w", err)
	}
	if len(ct) > MaxPlaintext+16 {
		return nil, errors.New("e2e: message too large")
	}
	var gcm cipher.AEAD
	if b.Alg == AlgPQ {
		kct, derr := decode(b.KCT)
		if derr != nil || len(kct) != mlkem.CiphertextSize768 {
			return nil, errors.New("e2e: bad ML-KEM ciphertext")
		}
		kemShared, derr := k.KEM.Decapsulate(kct)
		if derr != nil {
			return nil, errors.New("e2e: bad ML-KEM ciphertext")
		}
		gcm, err = aeadPQ(k.EC, epk, epk, kemShared, kct, info)
	} else {
		gcm, err = aead(k.EC, epk, info)
	}
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, errors.New("e2e: bad nonce length")
	}
	out, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, errors.New("e2e: the message can't be opened with this key (wrong key, or it was changed)")
	}
	return out, nil
}

// Valid reports whether the box is shaped like one this package makes.
func (b Box) Valid() bool {
	if b.Alg == AlgPQ {
		return b.EPK != "" && b.Nonce != "" && b.CT != "" && b.KCT != ""
	}
	return b.Alg == Alg && b.EPK != "" && b.Nonce != "" && b.CT != "" && b.KCT == ""
}

// PostQuantum reports whether the box is a post-quantum one.
func (b Box) PostQuantum() bool { return b.Alg == AlgPQ }

// aeadPQ is the hybrid key: priv/pub are the ECDH pair (either side), epk
// the sender's ephemeral key; the recipient's P-256 key is whichever of
// priv's and pub's isn't epk.
func aeadPQ(priv *ecdh.PrivateKey, pub, epk *ecdh.PublicKey, kemShared, kct []byte, info string) (cipher.AEAD, error) {
	secret, err := priv.ECDH(pub)
	if err != nil {
		return nil, err
	}
	rpk := pub
	if pub.Equal(epk) {
		rpk = priv.PublicKey()
	}
	ikm := append(append([]byte(nil), secret...), kemShared...)
	salt := append(append(append([]byte(nil), epk.Bytes()...), rpk.Bytes()...), kct...)
	key, err := hkdf.Key(sha256.New, ikm, salt, info+"+mlkem768", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func aead(priv *ecdh.PrivateKey, pub *ecdh.PublicKey, info string) (cipher.AEAD, error) {
	secret, err := priv.ECDH(pub)
	if err != nil {
		return nil, err
	}
	key, err := hkdf.Key(sha256.New, secret, nil, info, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func decode(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.NewReplacer("-", "+", "_", "/").Replace(s)
	s = strings.TrimRight(s, "=")
	return base64.RawStdEncoding.DecodeString(s)
}
