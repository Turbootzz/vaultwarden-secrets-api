package vaultwarden

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

// COSE algorithm and header constants used by Bitwarden V2 encryption.
// Values below -65536 are private-use identifiers defined by bitwarden/sdk-internal.
const (
	coseKeyTypeSymmetric = 4

	coseAlgA256GCM                  int64 = 3
	coseAlgXAes256Gcm               int64 = -70010
	coseAlgAes256CbcHmacSha256Aead  int64 = -70011

	coseHeaderAlg         int64 = 1
	coseHeaderContentType int64 = 3
	coseHeaderIV          int64 = 5

	coseKeyKty int64 = 1
	coseKeyAlg int64 = 3
	coseKeyK   int64 = -1

	coseTagEncrypt0 = 16

	coseContentTypePaddedUTF8 = "application/x.bitwarden.utf8-padded"

	xaes256gcmNonceSize = 24
	aes256gcmNonceSize  = 12
	utf8PadBlockSize    = 32
)

// xaes256gcmOpen decrypts ciphertext using XAES-256-GCM (https://c2sp.org/XAES-256-GCM).
// It derives a per-nonce 256-bit key via CMAC-AES256 counter-mode KDF and opens with AES-256-GCM.
func xaes256gcmOpen(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("xaes-256-gcm: invalid key length %d (expected 32)", len(key))
	}
	if len(nonce) != xaes256gcmNonceSize {
		return nil, fmt.Errorf("xaes-256-gcm: invalid nonce length %d (expected %d)", len(nonce), xaes256gcmNonceSize)
	}

	derivedKey, err := xaes256gcmDeriveKey(key, nonce[:12])
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(derivedKey)
	if err != nil {
		return nil, fmt.Errorf("xaes-256-gcm: new aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("xaes-256-gcm: new gcm: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce[12:], ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("xaes-256-gcm: decrypt: %w", err)
	}
	return plaintext, nil
}

// xaes256gcmDeriveKey implements the C2SP XAES-256-GCM key derivation:
// K1 = dbl(AES(key, 0^16))
// M1 = [0x00, 0x01, 'X', 0x00] || noncePrefix(12)
// M2 = [0x00, 0x02, 'X', 0x00] || noncePrefix(12)
// return AES(key, M1 ^ K1) || AES(key, M2 ^ K1)
func xaes256gcmDeriveKey(key, noncePrefix []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("xaes-256-gcm: derive key cipher: %w", err)
	}

	var zero [aes.BlockSize]byte
	var l [aes.BlockSize]byte
	block.Encrypt(l[:], zero[:])

	var k1 [aes.BlockSize]byte
	var carry byte
	for i := aes.BlockSize - 1; i >= 0; i-- {
		next := (l[i] << 1) | carry
		carry = l[i] >> 7
		k1[i] = next
	}
	if carry != 0 {
		k1[aes.BlockSize-1] ^= 0x87
	}

	var m1, m2 [aes.BlockSize]byte
	m1[0], m1[1], m1[2], m1[3] = 0x00, 0x01, 'X', 0x00
	m2[0], m2[1], m2[2], m2[3] = 0x00, 0x02, 'X', 0x00
	copy(m1[4:], noncePrefix)
	copy(m2[4:], noncePrefix)

	for i := range aes.BlockSize {
		m1[i] ^= k1[i]
		m2[i] ^= k1[i]
	}

	derived := make([]byte, 32)
	block.Encrypt(derived[:16], m1[:])
	block.Encrypt(derived[16:], m2[:])
	return derived, nil
}

// parseSymmetricKeyBytes parses a decrypted Bitwarden symmetric key payload.
// It accepts:
//   - legacy 64-byte AES-256-CBC-HMAC keys (encKey[32] || macKey[32]),
//   - padded byte-array-encoded COSE_Keys (>= 65 bytes, per bitwarden_crypto pad_key), and
//   - unpadded raw CBOR COSE_Keys (used inside COSE envelopes).
func parseSymmetricKeyBytes(raw []byte, label string) (SymmetricKey, error) {
	if len(raw) == 64 {
		return SymmetricKey{
			EncKey: append([]byte(nil), raw[:32]...),
			MacKey: append([]byte(nil), raw[32:]...),
		}, nil
	}

	// Byte-array-encoded COSE keys are padded to at least 65 bytes with trailing length bytes.
	if len(raw) >= 65 {
		if unpadded, ok := tryStripBitwardenKeyPadding(raw); ok {
			if key, err := parseCOSEKey(unpadded); err == nil {
				return key, nil
			}
		}
	}

	// Direct unpadded COSE_Key (e.g., unwrapped from a type 7 COSE_Encrypt0 envelope).
	if len(raw) > 0 && (raw[0]>>5) == 5 {
		return parseCOSEKey(raw)
	}

	return SymmetricKey{}, fmt.Errorf("unexpected %s length: %d (expected 64 or COSE_Key)", label, len(raw))
}

// tryStripBitwardenKeyPadding removes PKCS#7-like trailing padding used by Bitwarden
// to ensure COSE-encoded symmetric keys in legacy byte arrays are at least 65 bytes.
func tryStripBitwardenKeyPadding(data []byte) ([]byte, bool) {
	if len(data) == 0 {
		return nil, false
	}
	padLen := int(data[len(data)-1])
	if padLen == 0 || padLen >= len(data) {
		return nil, false
	}
	for i := len(data) - padLen; i < len(data); i++ {
		if data[i] != byte(padLen) {
			return nil, false
		}
	}
	return data[:len(data)-padLen], true
}

// parseCOSEKey decodes a CBOR-encoded COSE_Key map into a SymmetricKey.
func parseCOSEKey(data []byte) (SymmetricKey, error) {
	var m map[int64]any
	if err := cbor.Unmarshal(data, &m); err != nil {
		return SymmetricKey{}, fmt.Errorf("decode COSE_Key: %w", err)
	}

	kty, ok := toInt64(m[coseKeyKty])
	if !ok || kty != coseKeyTypeSymmetric {
		return SymmetricKey{}, fmt.Errorf("COSE_Key: unsupported kty %v (expected %d)", m[coseKeyKty], coseKeyTypeSymmetric)
	}

	alg, ok := toInt64(m[coseKeyAlg])
	if !ok {
		return SymmetricKey{}, errors.New("COSE_Key: missing alg")
	}

	k, ok := m[coseKeyK].([]byte)
	if !ok {
		return SymmetricKey{}, errors.New("COSE_Key: missing symmetric key bytes (-1)")
	}

	switch alg {
	case coseAlgXAes256Gcm, coseAlgA256GCM:
		if len(k) != 32 {
			return SymmetricKey{}, fmt.Errorf("COSE_Key alg %d: invalid key length %d (expected 32)", alg, len(k))
		}
		return SymmetricKey{
			EncKey: append([]byte(nil), k...),
			Alg:    alg,
		}, nil
	case coseAlgAes256CbcHmacSha256Aead:
		if len(k) != 64 {
			return SymmetricKey{}, fmt.Errorf("COSE_Key alg %d: invalid key length %d (expected 64)", alg, len(k))
		}
		return SymmetricKey{
			EncKey: append([]byte(nil), k[:32]...),
			MacKey: append([]byte(nil), k[32:]...),
			Alg:    alg,
		}, nil
	default:
		return SymmetricKey{}, fmt.Errorf("COSE_Key: unsupported alg %d", alg)
	}
}

// decryptCOSEEncrypt0 decrypts an RFC 9052 COSE_Encrypt0 message (Bitwarden encType 7).
func decryptCOSEEncrypt0(data []byte, key SymmetricKey) ([]byte, error) {
	var rawMsg any
	if err := cbor.Unmarshal(data, &rawMsg); err != nil {
		return nil, fmt.Errorf("decode COSE_Encrypt0: %w", err)
	}

	// Unwrap optional CBOR tag 16 (COSE_Encrypt0).
	if tag, ok := rawMsg.(cbor.Tag); ok {
		if tag.Number != coseTagEncrypt0 {
			return nil, fmt.Errorf("COSE_Encrypt0: unexpected CBOR tag %d", tag.Number)
		}
		rawMsg = tag.Content
	}

	parts, ok := rawMsg.([]any)
	if !ok || len(parts) != 3 {
		return nil, errors.New("COSE_Encrypt0: expected 3-element array")
	}

	protectedBytes, ok := parts[0].([]byte)
	if !ok {
		return nil, errors.New("COSE_Encrypt0: protected header must be bstr")
	}
	ciphertext, ok := parts[2].([]byte)
	if !ok {
		return nil, errors.New("COSE_Encrypt0: ciphertext must be bstr")
	}

	unprotected, ok := toInt64Map(parts[1])
	if !ok {
		return nil, errors.New("COSE_Encrypt0: unprotected header must be map")
	}

	var protected map[int64]any
	if len(protectedBytes) > 0 {
		if err := cbor.Unmarshal(protectedBytes, &protected); err != nil {
			return nil, fmt.Errorf("COSE_Encrypt0: decode protected header: %w", err)
		}
	}

	alg, ok := toInt64(protected[coseHeaderAlg])
	if !ok {
		return nil, errors.New("COSE_Encrypt0: missing protected alg")
	}

	iv, ok := unprotected[coseHeaderIV].([]byte)
	if !ok {
		return nil, errors.New("COSE_Encrypt0: missing unprotected iv")
	}

	// RFC 9052 §5.3 Enc_structure = ["Encrypt0", body_protected, external_aad].
	aad, err := cbor.Marshal([]any{"Encrypt0", protectedBytes, []byte{}})
	if err != nil {
		return nil, fmt.Errorf("COSE_Encrypt0: encode Enc_structure AAD: %w", err)
	}

	var plaintext []byte
	switch alg {
	case coseAlgXAes256Gcm:
		if key.Alg != 0 && key.Alg != coseAlgXAes256Gcm {
			return nil, fmt.Errorf("COSE_Encrypt0: key alg %d does not match message alg %d", key.Alg, alg)
		}
		plaintext, err = xaes256gcmOpen(key.EncKey, iv, ciphertext, aad)
	case coseAlgA256GCM:
		if len(key.EncKey) != 32 {
			return nil, fmt.Errorf("COSE_Encrypt0 A256GCM: invalid key length %d (expected 32)", len(key.EncKey))
		}
		if len(iv) != aes256gcmNonceSize {
			return nil, fmt.Errorf("COSE_Encrypt0 A256GCM: invalid nonce length %d (expected %d)", len(iv), aes256gcmNonceSize)
		}
		var block cipher.Block
		block, err = aes.NewCipher(key.EncKey)
		if err != nil {
			return nil, fmt.Errorf("COSE_Encrypt0 A256GCM: new aes cipher: %w", err)
		}
		var gcm cipher.AEAD
		gcm, err = cipher.NewGCM(block)
		if err != nil {
			return nil, fmt.Errorf("COSE_Encrypt0 A256GCM: new gcm: %w", err)
		}
		plaintext, err = gcm.Open(nil, iv, ciphertext, aad)
	default:
		return nil, fmt.Errorf("COSE_Encrypt0: unsupported alg %d", alg)
	}
	if err != nil {
		return nil, err
	}

	if cty, ok := protected[coseHeaderContentType].(string); ok && cty == coseContentTypePaddedUTF8 {
		plaintext, err = pkcs7Unpad(plaintext, utf8PadBlockSize)
		if err != nil {
			return nil, fmt.Errorf("COSE_Encrypt0: unpad UTF-8 content: %w", err)
		}
	}

	return plaintext, nil
}

func toInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case uint64:
		return int64(n), true
	case int:
		return int64(n), true
	default:
		return 0, false
	}
}

func toInt64Map(v any) (map[int64]any, bool) {
	switch m := v.(type) {
	case map[any]any:
		out := make(map[int64]any, len(m))
		for k, val := range m {
			if ki, ok := toInt64(k); ok {
				out[ki] = val
			}
		}
		return out, true
	case map[int64]any:
		return m, true
	default:
		return nil, false
	}
}
