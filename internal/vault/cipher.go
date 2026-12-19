package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

const (
	KeySize   = 32 // AES-256
	NonceSize = 12 // Standard 96-bit GCM nonce size
)

var (
	ErrInvalidKeyLength   = errors.New("invalid AES-256 key length")
	ErrInvalidNonceLength = errors.New("invalid GCM nonce length")
)

// DeriveKey derives a domain-separated 32-byte key from masterKeyMaterial and
// per-user/context salt using HKDF-SHA256. Keep auth verifiers separate from
// encryption keys.
func DeriveKey(masterKeyMaterial, salt []byte, info string) ([]byte, error) {
	if len(masterKeyMaterial) == 0 {
		return nil, errors.New("master key material must not be empty")
	}
	if info == "" {
		return nil, errors.New("domain info label must not be empty")
	}

	reader := hkdf.New(sha256.New, masterKeyMaterial, salt, []byte("zero-trust-vault:"+info))
	key := make([]byte, KeySize)
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, fmt.Errorf("derive key with hkdf: %w", err)
	}
	return key, nil
}

// BuildAAD constructs canonical Additional Authenticated Data binding the
// ciphertext to its owner and secret name so rows cannot be swapped silently.
func BuildAAD(ownerID, secretName string) []byte {
	return []byte("owner=" + ownerID + "|name=" + secretName)
}

// EncryptGCM encrypts plaintext with AES-256-GCM using a fresh 12-byte nonce.
// The returned ciphertext includes the GCM authentication tag.
func EncryptGCM(key, plaintext, aad []byte) (ciphertext []byte, nonce []byte, err error) {
	if len(key) != KeySize {
		return nil, nil, ErrInvalidKeyLength
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, fmt.Errorf("create aes cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, fmt.Errorf("create gcm: %w", err)
	}

	nonce = make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, fmt.Errorf("generate nonce: %w", err)
	}

	sealed := gcm.Seal(nil, nonce, plaintext, aad)
	return sealed, nonce, nil
}

// DecryptGCM authenticates and decrypts ciphertext using the stored nonce and AAD.
func DecryptGCM(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, ErrInvalidKeyLength
	}
	if len(nonce) != NonceSize {
		return nil, ErrInvalidNonceLength
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create aes cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create gcm: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt or authenticate payload: %w", err)
	}

	return plaintext, nil
}