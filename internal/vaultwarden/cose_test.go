package vaultwarden

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestXAES256GCMOpen_C2SPVector(t *testing.T) {
	key, err := hex.DecodeString("0101010101010101010101010101010101010101010101010101010101010101")
	if err != nil {
		t.Fatalf("decode key: %v", err)
	}
	nonce := []byte("ABCDEFGHIJKLMNOPQRSTUVWX")
	ct, err := hex.DecodeString("ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271")
	if err != nil {
		t.Fatalf("decode ciphertext: %v", err)
	}

	got, err := xaes256gcmOpen(key, nonce, ct, nil)
	if err != nil {
		t.Fatalf("xaes256gcmOpen() error: %v", err)
	}
	if string(got) != "XAES-256-GCM" {
		t.Fatalf("got %q, want %q", string(got), "XAES-256-GCM")
	}

	// Tampered ciphertext must fail authentication.
	ct[0] ^= 0xff
	if _, err := xaes256gcmOpen(key, nonce, ct, nil); err == nil {
		t.Fatal("expected error for tampered ciphertext")
	}
}

func TestParseSymmetricKeyBytes_LegacyAndCOSE(t *testing.T) {
	// Legacy 64-byte AES-CBC-HMAC key.
	legacy := bytes.Repeat([]byte{0x42}, 64)
	gotLegacy, err := parseSymmetricKeyBytes(legacy, "symmetric key")
	if err != nil {
		t.Fatalf("legacy key parse error: %v", err)
	}
	if gotLegacy.Alg != 0 || len(gotLegacy.EncKey) != 32 || len(gotLegacy.MacKey) != 32 {
		t.Fatalf("unexpected legacy key: alg=%d enc=%d mac=%d", gotLegacy.Alg, len(gotLegacy.EncKey), len(gotLegacy.MacKey))
	}

	// Build a COSE_Key matching Bitwarden's V2 XAES-256-GCM user key structure.
	rawKey := bytes.Repeat([]byte{0x11}, 32)
	kid := bytes.Repeat([]byte{0x22}, 16)
	coseMap := map[int64]any{
		1:  int64(4),
		2:  kid,
		3:  coseAlgXAes256Gcm,
		4:  []int64{3, 4, 5, 6},
		-1: rawKey,
	}
	coseBytes, err := cbor.Marshal(coseMap)
	if err != nil {
		t.Fatalf("marshal COSE_Key: %v", err)
	}

	// Unpadded direct COSE_Key.
	gotUnpadded, err := parseSymmetricKeyBytes(coseBytes, "symmetric key")
	if err != nil {
		t.Fatalf("unpadded COSE_Key parse error: %v", err)
	}
	if gotUnpadded.Alg != coseAlgXAes256Gcm || !bytes.Equal(gotUnpadded.EncKey, rawKey) || len(gotUnpadded.MacKey) != 0 {
		t.Fatalf("unexpected unpadded COSE_Key: alg=%d macLen=%d", gotUnpadded.Alg, len(gotUnpadded.MacKey))
	}

	// Bitwarden legacy-byte-array padded COSE_Key (>= 65 bytes).
	padded := append(append([]byte(nil), coseBytes...), 0x01)
	gotPadded, err := parseSymmetricKeyBytes(padded, "symmetric key")
	if err != nil {
		t.Fatalf("padded COSE_Key parse error: %v", err)
	}
	if gotPadded.Alg != coseAlgXAes256Gcm || !bytes.Equal(gotPadded.EncKey, rawKey) {
		t.Fatalf("unexpected padded COSE_Key: alg=%d", gotPadded.Alg)
	}

	// Short invalid key must still error.
	if _, err := parseSymmetricKeyBytes([]byte("short"), "symmetric key"); err == nil {
		t.Fatal("expected error for invalid short key")
	}
}

func TestDecryptCOSEEncrypt0_XAes256GcmRoundTrip(t *testing.T) {
	keyBytes := bytes.Repeat([]byte{0x07}, 32)
	key := SymmetricKey{EncKey: keyBytes, Alg: coseAlgXAes256Gcm}
	nonce := []byte("0123456789abcdefABCDEFGH") // 24 bytes
	plaintext := []byte("hello-vaultwarden-v2")

	// Seal with XAES-256-GCM matching COSE_Encrypt0 Enc_structure AAD.
	prot, err := cbor.Marshal(map[int64]any{
		coseHeaderAlg: coseAlgXAes256Gcm,
	})
	if err != nil {
		t.Fatalf("marshal protected header: %v", err)
	}
	aad, err := cbor.Marshal([]any{"Encrypt0", prot, []byte{}})
	if err != nil {
		t.Fatalf("marshal AAD: %v", err)
	}

	derived, err := xaes256gcmDeriveKey(keyBytes, nonce[:12])
	if err != nil {
		t.Fatalf("derive key: %v", err)
	}
	block, err := aes.NewCipher(derived)
	if err != nil {
		t.Fatalf("aes: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("gcm: %v", err)
	}
	ct := gcm.Seal(nil, nonce[12:], plaintext, aad)

	msg := []any{prot, map[int64]any{coseHeaderIV: nonce}, ct}
	raw, err := cbor.Marshal(msg)
	if err != nil {
		t.Fatalf("marshal COSE_Encrypt0: %v", err)
	}

	// Verify via ParseCipherString("7.<b64>") + Decrypt.
	cs, err := ParseCipherString("7." + base64.StdEncoding.EncodeToString(raw))
	if err != nil {
		t.Fatalf("ParseCipherString(7.) error: %v", err)
	}
	got, err := cs.Decrypt(key)
	if err != nil {
		t.Fatalf("Decrypt() error: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("got %q, want %q", got, plaintext)
	}

	// Verify optional CBOR tag 16 wrapper is also accepted.
	tagged, err := cbor.Marshal(cbor.Tag{Number: coseTagEncrypt0, Content: msg})
	if err != nil {
		t.Fatalf("marshal tagged COSE_Encrypt0: %v", err)
	}
	gotTagged, err := decryptCOSEEncrypt0(tagged, key)
	if err != nil {
		t.Fatalf("decryptCOSEEncrypt0(tagged) error: %v", err)
	}
	if !bytes.Equal(gotTagged, plaintext) {
		t.Fatalf("tagged got %q, want %q", gotTagged, plaintext)
	}
}

// AEAD keys have no MacKey, so the type 0 guard must also look at Alg.
func TestDecrypt_RejectsType0UnderCOSEKey(t *testing.T) {
	cs := &CipherString{Type: EncTypeAesCbc256_B64, IV: make([]byte, aes.BlockSize), CT: make([]byte, aes.BlockSize)}
	for _, alg := range []int64{coseAlgXAes256Gcm, coseAlgA256GCM} {
		_, err := cs.Decrypt(SymmetricKey{EncKey: bytes.Repeat([]byte{0x07}, 32), Alg: alg})
		if err == nil || !strings.Contains(err.Error(), "refusing unauthenticated type 0") {
			t.Fatalf("alg %d: got err %v, want type 0 refusal", alg, err)
		}
	}
}
