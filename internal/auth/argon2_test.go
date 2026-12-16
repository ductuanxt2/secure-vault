package auth

import "testing"

func TestHashAndVerifyPassword(t *testing.T) {
	// Use lighter test parameters so unit tests stay fast.
	testParams := Argon2Params{
		Memory:      16 * 1024,
		Time:        1,
		Threads:     1,
		KeyLen:      32,
		SaltByteLen: 16,
	}

	hash, err := HashPassword("superdupercool123", testParams)
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}

	ok, err := VerifyPassword("superdupercool123", hash)
	if err != nil {
		t.Fatalf("VerifyPassword failed: %v", err)
	}
	if !ok {
		t.Fatal("expected valid password to verify as true")
	}

	wrong, err := VerifyPassword("wrong-password", hash)
	if err != nil {
		t.Fatalf("VerifyPassword on wrong password failed: %v", err)
	}
	if wrong {
		t.Fatal("expected wrong password to verify as false")
	}
}

func TestVerifyPasswordInvalidFormat(t *testing.T) {
	ok, err := VerifyPassword("anything", "not-a-valid-hash")
	if err == nil {
		t.Fatal("expected error for malformed hash")
	}
	if ok {
		t.Fatal("expected ok=false for malformed hash")
	}
}