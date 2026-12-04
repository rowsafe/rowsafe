package protocol

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestSealPostQuantum(t *testing.T) {
	k, err := GenerateSealKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := k.Public()
	if !strings.Contains(pub, ".") || !SealKeyPostQuantum(pub) {
		t.Fatalf("hybrid key expected: %.40s", pub)
	}
	if _, err := ParseSealKey(pub); err != nil {
		t.Fatal(err)
	}
	s, err := Seal(pub, []byte("task_1"), []byte("hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	if !s.PostQuantum() || s.KEMCiphertext == "" {
		t.Fatalf("version 2 expected: %+v", s)
	}
	got, err := k.Open([]byte("task_1"), s)
	if err != nil || string(got) != "hunter2" {
		t.Fatalf("open: %q %v", got, err)
	}
	if _, err := k.Open([]byte("task_2"), s); err == nil {
		t.Fatal("opened with another task's aad")
	}
	if _, err := Open(k.EC, []byte("task_1"), s); err == nil {
		t.Fatal("a P-256 key alone opened a version 2 secret")
	}
	// The ML-KEM ciphertext is bound: another one fails.
	other, _ := Seal(pub, []byte("task_1"), []byte("x"))
	bad := *s
	bad.KEMCiphertext = other.KEMCiphertext
	if _, err := k.Open([]byte("task_1"), &bad); err == nil {
		t.Fatal("opened with a swapped kct")
	}

	// Old agents get the classic part and seal version 1; the hybrid key opens it.
	classic := ClassicSealKey(pub)
	if SealKeyPostQuantum(classic) || strings.Contains(classic, ".") {
		t.Fatalf("classic key: %q", classic)
	}
	v1, err := Seal(classic, []byte("task_1"), []byte("old"))
	if err != nil || v1.Version != 1 || v1.KEMCiphertext != "" {
		t.Fatalf("v1: %+v %v", v1, err)
	}
	if got, err := k.Open([]byte("task_1"), v1); err != nil || string(got) != "old" {
		t.Fatalf("open v1: %q %v", got, err)
	}

	// Bytes round trip, and a 32-byte key is P-256 only.
	k2, err := ParseSealPrivateKey(k.Bytes())
	if err != nil || k2.Public() != pub {
		t.Fatalf("round trip: %v", err)
	}
	k3, err := ParseSealPrivateKey(k.Bytes()[:32])
	if err != nil || k3.Public() != classic {
		t.Fatalf("P-256 only: %v", err)
	}
	if _, err := ParseSealPrivateKey(make([]byte, 40)); err == nil {
		t.Fatal("40 bytes accepted")
	}

	for _, bad := range []string{pub + "x", classic + ".", classic + ".AAAA"} {
		if _, err := ParseSealKey(bad); err == nil {
			t.Fatalf("accepted %.20s…", bad)
		}
	}
}

// sealVectorPQ is the post-quantum vector shared with the dashboard
// (web/src/lib/dbadmin/seal-vector-pq.json in the platform repo): a fixed
// recipient key, a secret sealed by Go and one sealed by the browser.
type sealVectorPQ struct {
	// RecipientKey is SealKey.Bytes (base64url: P-256 scalar and ML-KEM
	// seed); RecipientPublic its public key as the browser sends it.
	RecipientKey    string        `json:"recipient_key"`
	RecipientPublic string        `json:"recipient_public"`
	AAD             string        `json:"aad"`
	Plaintext       string        `json:"plaintext"`
	SealedByGo      *SealedSecret `json:"sealed_by_go"`
	SealedByWeb     *SealedSecret `json:"sealed_by_webcrypto,omitempty"`
}

const sealVectorPQPath = "testdata/dbadmin-seal-vector-pq.json"

// TestSealVectorPQ opens the browser-sealed secret with Go, and checks the
// Go-sealed one opens (the dashboard opens both too).
// -update-seal-vector makes the file (a new key) or re-seals sealed_by_go.
func TestSealVectorPQ(t *testing.T) {
	var v sealVectorPQ
	data, err := os.ReadFile(sealVectorPQPath)
	switch {
	case err == nil:
		if err := json.Unmarshal(data, &v); err != nil {
			t.Fatal(err)
		}
	case os.IsNotExist(err) && *updateVector:
		k, _ := GenerateSealKey()
		v = sealVectorPQ{RecipientKey: b64.EncodeToString(k.Bytes()), RecipientPublic: k.Public(), AAD: "task_01J9ZSEALVECTORPQ",
			Plaintext: `{"passphrase":"post-quantum test vector, not a real secret"}`}
	default:
		t.Fatal(err)
	}
	raw, err := b64.DecodeString(v.RecipientKey)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ParseSealPrivateKey(raw)
	if err != nil || k.KEM == nil {
		t.Fatalf("recipient_key: %v", err)
	}
	if k.Public() != v.RecipientPublic {
		t.Fatal("recipient_public doesn't match recipient_key")
	}
	if *updateVector {
		if v.SealedByGo, err = Seal(v.RecipientPublic, []byte(v.AAD), []byte(v.Plaintext)); err != nil {
			t.Fatal(err)
		}
		out, _ := json.MarshalIndent(v, "", "  ")
		if err := os.WriteFile(sealVectorPQPath, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if !v.SealedByGo.PostQuantum() {
		t.Fatal("sealed_by_go isn't post-quantum")
	}
	for name, s := range map[string]*SealedSecret{"go": v.SealedByGo, "webcrypto": v.SealedByWeb} {
		if s == nil {
			t.Logf("no secret sealed by %s yet", name)
			continue
		}
		got, err := k.Open([]byte(v.AAD), s)
		if err != nil || string(got) != v.Plaintext {
			t.Errorf("open sealed by %s: %q %v", name, got, err)
		}
	}
}
