package vault

import (
	"bytes"
	"testing"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	master := []byte("super-secret-master-material-for-tests")
	salt := []byte("user-kdf-salt-16")

	key, err := DeriveKey(master, salt, "vault-item-aes256gcm")
	if err != nil {
		t.Fatalf("DeriveKey failed: %v", err)
	}

	aad := BuildAAD("11111111-1111-1111-1111-111111111111", "prod-api-key")
	plaintext := []byte("sk_live_9876543210")

	ciphertext, nonce, err := EncryptGCM(key, plaintext, aad)
	if err != nil {
		t.Fatalf("EncryptGCM failed: %v", err)
	}
	if len(nonce) != NonceSize {
		t.Fatalf("expected nonce length %d, got %d", NonceSize, len(nonce))
	}

	decrypted, err := DecryptGCM(key, nonce, ciphertext, aad)
	if err != nil {
		t.Fatalf("DecryptGCM failed: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("expected %q, got %q", plaintext, decrypted)
	}
}

func TestDomainSeparationProducesDifferentKeys(t *testing.T) {
	master := []byte("shared-master-material")
	salt := []byte("salt-value")

	authKey, err := DeriveKey(master, salt, "auth-verifier")
	if err != nil {
		t.Fatalf("DeriveKey(auth) failed: %v", err)
	}
	encKey, err := DeriveKey(master, salt, "vault-item-aes256gcm")
	if err != nil {
		t.Fatalf("DeriveKey(enc) failed: %v", err)
	}

	if bytes.Equal(authKey, encKey) {
		t.Fatal("expected distinct keys for distinct domains")
	}
}

func TestFreshNoncePerEncryption(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, KeySize)
	aad := BuildAAD("user-1", "token")
	plaintext := []byte("same-secret")

	ct1, n1, err := EncryptGCM(key, plaintext, aad)
	if err != nil {
		t.Fatalf("first EncryptGCM failed: %v", err)
	}
	ct2, n2, err := EncryptGCM(key, plaintext, aad)
	if err != nil {
		t.Fatalf("second EncryptGCM failed: %v", err)
	}

	if bytes.Equal(n1, n2) {
		t.Fatal("expected distinct nonces across encryptions")
	}
	if bytes.Equal(ct1, ct2) {
		t.Fatal("expected distinct ciphertexts across encryptions")
	}
}

func TestTamperAndWrongKeyRejected(t *testing.T) {
	key := bytes.Repeat([]byte{0x11}, KeySize)
	wrongKey := bytes.Repeat([]byte{0x22}, KeySize)
	aad := BuildAAD("user-1", "db-password")

	ciphertext, nonce, err := EncryptGCM(key, []byte("hunter2"), aad)
	if err != nil {
		t.Fatalf("EncryptGCM failed: %v", err)
	}

	if _, err := DecryptGCM(wrongKey, nonce, ciphertext, aad); err == nil {
		t.Fatal("expected wrong key to fail decryption")
	}

	tamperedCT := append([]byte(nil), ciphertext...)
	tamperedCT[len(tamperedCT)-1] ^= 0x01
	if _, err := DecryptGCM(key, nonce, tamperedCT, aad); err == nil {
		t.Fatal("expected tampered ciphertext/tag to fail decryption")
	}

	wrongAAD := BuildAAD("user-2", "db-password")
	if _, err := DecryptGCM(key, nonce, ciphertext, wrongAAD); err == nil {
		t.Fatal("expected mismatched AAD to fail decryption")
	}
}