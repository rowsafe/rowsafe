package protocol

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

// Sealing passwords end to end (Databases & users).
//
// A new password is made on the database server and must reach only the
// person who asked for it: never Rowsafe's control plane, its logs or its
// database. The scheme is a standard ECIES built from WebCrypto primitives,
// so a browser can open it with no library:
//
//  1. The requester (browser or CLI) generates an ephemeral ECDH P-256 key
//     pair and keeps the private key in memory only (in the browser it is
//     non-extractable). It sends the public key with the request:
//     base64url (no padding) of the 65-byte uncompressed point
//     (WebCrypto exportKey("raw")).
//  2. The agent generates its own ephemeral P-256 key pair, computes the
//     ECDH shared secret (the 32-byte x coordinate, WebCrypto deriveBits
//     256) and derives a 256-bit AES key with HKDF-SHA256:
//     salt = agent public key || requester public key (both raw, 65 bytes
//     each), info = "rowsafe-dbadmin-v1".
//  3. It encrypts the JSON DBSecret with AES-256-GCM, a random 12-byte
//     nonce and the task's ID as additional data (so a ciphertext can't be
//     passed off as another task's), and returns SealedSecret: its public
//     key, the nonce and the ciphertext (with GCM's 16-byte tag appended,
//     as WebCrypto produces and expects).
//
// The control plane stores the SealedSecret apart from the task, gives it
// once to whoever asked for the task and deletes it (or after
// DBAdminSecretTTL). Without the requester's private key, which never
// leaves their browser's memory, it is useless.
//
// Version 2 adds post-quantum key encapsulation (hybrid, like TLS's
// X25519MLKEM768): the requester's key is "<P-256 key>.<ML-KEM-768
// encapsulation key>" (both base64url, no padding; see SealKey). The agent
// also encapsulates to the ML-KEM-768 key (FIPS 203) and the AES key is
// HKDF-SHA256 over both shared secrets:
//
//	ikm  = ECDH shared secret (32) || ML-KEM shared secret (32)
//	salt = agent public key || requester P-256 key || ML-KEM ciphertext
//	info = "rowsafe-dbadmin-v2"
//
// so opening it needs both the P-256 and the ML-KEM private keys: it stays
// secret while either holds, against a quantum computer too. SealedSecret
// carries the ML-KEM ciphertext in "kct". A requester key without the
// ML-KEM part gets version 1, and agents from before version 2 only know
// the P-256 part: the control plane gives them that part alone
// (ClassicSealKey).

// SealAlg names the scheme above (SealedSecret.Alg).
const SealAlg = "ECDH-P256+HKDF-SHA256+A256GCM"

// SealInfo is the HKDF info string.
const SealInfo = "rowsafe-dbadmin-v1"

// SealAlgPQ and SealInfoPQ are version 2's (hybrid with ML-KEM-768).
const (
	SealAlgPQ  = "ECDH-P256+MLKEM768+HKDF-SHA256+A256GCM"
	SealInfoPQ = "rowsafe-dbadmin-v2"
)

// SealedSecret is a DBSecret encrypted to the requester's key.
type SealedSecret struct {
	Version int    `json:"v"`   // 1
	Alg     string `json:"alg"` // SealAlg
	// EPK is the agent's ephemeral public key (base64url, raw point).
	EPK        string `json:"epk"`
	Nonce      string `json:"nonce"` // base64url, 12 bytes
	Ciphertext string `json:"ct"`    // base64url, ciphertext || 16-byte tag
	// KEMCiphertext is the ML-KEM-768 ciphertext (base64url, 1088 bytes),
	// version 2 only.
	KEMCiphertext string `json:"kct,omitempty"`
}

// PostQuantum reports whether s is sealed with the hybrid scheme.
func (s *SealedSecret) PostQuantum() bool { return s != nil && s.Version == 2 && s.Alg == SealAlgPQ }

var b64 = base64.RawURLEncoding

// sealRecipient is a parsed requester key: P-256, and ML-KEM-768 when
// the key is a version 2 one.
type sealRecipient struct {
	ec  *ecdh.PublicKey
	kem *mlkem.EncapsulationKey768
}

func parseSealRecipient(s string) (sealRecipient, error) {
	ecPart, kemPart, hybrid := strings.Cut(strings.TrimSpace(s), ".")
	ec, err := parseP256SealKey(ecPart)
	if err != nil {
		return sealRecipient{}, err
	}
	r := sealRecipient{ec: ec}
	if hybrid {
		raw, err := b64.DecodeString(trimPad(kemPart))
		if err != nil || len(raw) != mlkem.EncapsulationKeySize768 {
			return sealRecipient{}, errors.New("public_key's post-quantum part must be an ML-KEM-768 encapsulation key: base64url of 1184 bytes")
		}
		if r.kem, err = mlkem.NewEncapsulationKey768(raw); err != nil {
			return sealRecipient{}, errors.New("public_key's post-quantum part is not a valid ML-KEM-768 key")
		}
	}
	return r, nil
}

// ParseSealKey checks a requester's public key and returns its P-256 part:
// base64url of the raw uncompressed P-256 point, optionally followed by
// "." and the ML-KEM-768 encapsulation key (version 2). Padding is
// tolerated.
func ParseSealKey(s string) (*ecdh.PublicKey, error) {
	r, err := parseSealRecipient(s)
	if err != nil {
		return nil, err
	}
	return r.ec, nil
}

// SealKeyPostQuantum reports whether a requester key has the ML-KEM part.
func SealKeyPostQuantum(s string) bool {
	r, err := parseSealRecipient(s)
	return err == nil && r.kem != nil
}

// ClassicSealKey is a requester key without its ML-KEM part, for agents
// that only know version 1.
func ClassicSealKey(s string) string {
	ec, _, _ := strings.Cut(strings.TrimSpace(s), ".")
	return ec
}

func parseP256SealKey(s string) (*ecdh.PublicKey, error) {
	raw, err := b64.DecodeString(trimPad(s))
	if err != nil || len(raw) != 65 || raw[0] != 4 {
		return nil, errors.New("public_key must be a P-256 public key: base64url of the 65-byte uncompressed point")
	}
	pub, err := ecdh.P256().NewPublicKey(raw)
	if err != nil {
		return nil, errors.New("public_key is not a valid P-256 point")
	}
	return pub, nil
}

// EncodeSealKey encodes a public key the way ParseSealKey reads it.
func EncodeSealKey(pub *ecdh.PublicKey) string { return b64.EncodeToString(pub.Bytes()) }

func trimPad(s string) string {
	for len(s) > 0 && s[len(s)-1] == '=' {
		s = s[:len(s)-1]
	}
	return s
}

// sealKey derives the AES-256 key from an ECDH shared secret and both
// public keys (version 1).
func sealKey(shared, epk, rpk []byte) ([]byte, error) {
	salt := make([]byte, 0, len(epk)+len(rpk))
	salt = append(append(salt, epk...), rpk...)
	return hkdf.Key(sha256.New, shared, salt, SealInfo, 32)
}

// sealKeyPQ is version 2's: both shared secrets, salted with both P-256
// keys and the ML-KEM ciphertext.
func sealKeyPQ(ecShared, kemShared, epk, rpk, kct []byte) ([]byte, error) {
	ikm := make([]byte, 0, len(ecShared)+len(kemShared))
	ikm = append(append(ikm, ecShared...), kemShared...)
	salt := make([]byte, 0, len(epk)+len(rpk)+len(kct))
	salt = append(append(append(salt, epk...), rpk...), kct...)
	return hkdf.Key(sha256.New, ikm, salt, SealInfoPQ, 32)
}

func gcm(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal encrypts plaintext to the requester's public key (ParseSealKey's
// format), binding it to aad (the task ID). A key with an ML-KEM part gets
// version 2 (post-quantum hybrid), one without gets version 1.
func Seal(publicKey string, aad, plaintext []byte) (*SealedSecret, error) {
	r, err := parseSealRecipient(publicKey)
	if err != nil {
		return nil, err
	}
	rpk := r.ec
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := eph.ECDH(rpk)
	if err != nil {
		return nil, err
	}
	var key, kct []byte
	if r.kem != nil {
		kemShared, ct := r.kem.Encapsulate()
		kct = ct
		key, err = sealKeyPQ(shared, kemShared, eph.PublicKey().Bytes(), rpk.Bytes(), kct)
	} else {
		key, err = sealKey(shared, eph.PublicKey().Bytes(), rpk.Bytes())
	}
	if err != nil {
		return nil, err
	}
	aead, err := gcm(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := &SealedSecret{
		Version: 1, Alg: SealAlg,
		EPK:        b64.EncodeToString(eph.PublicKey().Bytes()),
		Nonce:      b64.EncodeToString(nonce),
		Ciphertext: b64.EncodeToString(aead.Seal(nil, nonce, plaintext, aad)),
	}
	if kct != nil {
		out.Version, out.Alg, out.KEMCiphertext = 2, SealAlgPQ, b64.EncodeToString(kct)
	}
	return out, nil
}

// Open decrypts a version 1 SealedSecret with the requester's P-256
// private key. SealKey.Open opens both versions.
func Open(priv *ecdh.PrivateKey, aad []byte, s *SealedSecret) ([]byte, error) {
	return open(priv, nil, aad, s)
}

func open(priv *ecdh.PrivateKey, kem *mlkem.DecapsulationKey768, aad []byte, s *SealedSecret) ([]byte, error) {
	if s == nil {
		return nil, errors.New("no sealed secret")
	}
	pq := s.Version == 2 && s.Alg == SealAlgPQ
	if !pq && (s.Version != 1 || s.Alg != SealAlg) {
		return nil, fmt.Errorf("unsupported sealed secret (version %d, %q)", s.Version, s.Alg)
	}
	if pq && kem == nil {
		return nil, errors.New("this secret is sealed with post-quantum encryption: open it with the ML-KEM key too")
	}
	epkRaw, err := b64.DecodeString(trimPad(s.EPK))
	if err != nil {
		return nil, errors.New("sealed secret: bad epk")
	}
	epk, err := ecdh.P256().NewPublicKey(epkRaw)
	if err != nil {
		return nil, errors.New("sealed secret: bad epk")
	}
	nonce, err := b64.DecodeString(trimPad(s.Nonce))
	if err != nil || len(nonce) != 12 {
		return nil, errors.New("sealed secret: bad nonce")
	}
	ct, err := b64.DecodeString(trimPad(s.Ciphertext))
	if err != nil {
		return nil, errors.New("sealed secret: bad ciphertext")
	}
	shared, err := priv.ECDH(epk)
	if err != nil {
		return nil, err
	}
	var key []byte
	if pq {
		kct, derr := b64.DecodeString(trimPad(s.KEMCiphertext))
		if derr != nil || len(kct) != mlkem.CiphertextSize768 {
			return nil, errors.New("sealed secret: bad kct")
		}
		kemShared, derr := kem.Decapsulate(kct)
		if derr != nil {
			return nil, errors.New("sealed secret: bad kct")
		}
		key, err = sealKeyPQ(shared, kemShared, epkRaw, priv.PublicKey().Bytes(), kct)
	} else {
		key, err = sealKey(shared, epkRaw, priv.PublicKey().Bytes())
	}
	if err != nil {
		return nil, err
	}
	aead, err := gcm(key)
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, errors.New("the sealed secret can't be opened with this key (wrong key, wrong task, or it was changed)")
	}
	return pt, nil
}

// SealKey is a requester's private key for version 2: P-256 and
// ML-KEM-768. The CLI makes one per request; the control plane keeps one
// as Rowsafe Cloud's recovery key.
type SealKey struct {
	EC  *ecdh.PrivateKey
	KEM *mlkem.DecapsulationKey768
}

// SealKeySize is the length of SealKey.Bytes: the P-256 scalar (32) and the
// ML-KEM-768 seed (64).
const SealKeySize = 32 + mlkem.SeedSize

// GenerateSealKey makes a fresh SealKey.
func GenerateSealKey() (*SealKey, error) {
	ec, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	kem, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return &SealKey{EC: ec, KEM: kem}, nil
}

// ParseSealPrivateKey reads SealKey.Bytes. A 32-byte P-256 scalar alone is
// accepted too: that key opens version 1 secrets only.
func ParseSealPrivateKey(raw []byte) (*SealKey, error) {
	if len(raw) != 32 && len(raw) != SealKeySize {
		return nil, fmt.Errorf("a seal key is %d bytes (P-256 scalar and ML-KEM-768 seed), or 32 (P-256 only)", SealKeySize)
	}
	ec, err := ecdh.P256().NewPrivateKey(raw[:32])
	if err != nil {
		return nil, err
	}
	k := &SealKey{EC: ec}
	if len(raw) == SealKeySize {
		if k.KEM, err = mlkem.NewDecapsulationKey768(raw[32:]); err != nil {
			return nil, err
		}
	}
	return k, nil
}

// Bytes is the P-256 scalar followed by the ML-KEM-768 seed (or the scalar
// alone for a P-256-only key).
func (k *SealKey) Bytes() []byte {
	out := append([]byte(nil), k.EC.Bytes()...)
	if k.KEM != nil {
		out = append(out, k.KEM.Bytes()...)
	}
	return out
}

// Public is the key to send with a request ("<P-256>.<ML-KEM-768>", or the
// P-256 part alone for a P-256-only key).
func (k *SealKey) Public() string {
	s := EncodeSealKey(k.EC.PublicKey())
	if k.KEM != nil {
		s += "." + b64.EncodeToString(k.KEM.EncapsulationKey().Bytes())
	}
	return s
}

// Open decrypts a SealedSecret of either version.
func (k *SealKey) Open(aad []byte, s *SealedSecret) ([]byte, error) {
	return open(k.EC, k.KEM, aad, s)
}
