package tokens

import (
	"errors"
	"testing"
	"time"
)

func TestGeneratorIssuesAndVerifiesAuthorizationToken(t *testing.T) {
	generator, err := NewGenerator(make([]byte, minimumSecretLength), time.Minute)
	if err != nil {
		t.Fatalf("NewGenerator() error = %v", err)
	}

	token, err := generator.Generate("198.51.100.7")
	if err != nil {
		t.Fatalf("Generate() error = %v", err)
	}
	if err := generator.Verify(token); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}

	encoded, err := Encode(token)
	if err != nil {
		t.Fatalf("Encode() error = %v", err)
	}
	if err := generator.VerifyString(encoded); err != nil {
		t.Fatalf("VerifyString() error = %v", err)
	}
	decoded, err := Decode(encoded)
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	if decoded.Subject != "198.51.100.7" {
		t.Fatalf("subject = %q", decoded.Subject)
	}
}

func TestGeneratorRejectsTamperedAndExpiredTokens(t *testing.T) {
	generator, err := NewGenerator(make([]byte, minimumSecretLength), time.Minute)
	if err != nil {
		t.Fatalf("NewGenerator() error = %v", err)
	}
	token, err := generator.Generate()
	if err != nil {
		t.Fatalf("Generate() error = %v", err)
	}

	token.Subject = "tampered"
	if err := generator.Verify(token); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("tampered Verify() error = %v, want %v", err, ErrInvalidSignature)
	}

	generator.now = func() time.Time {
		return time.Unix(0, token.ExpiresAt)
	}
	token, _ = generator.Generate()
	generator.now = func() time.Time {
		return time.Unix(0, token.ExpiresAt)
	}
	if err := generator.Verify(token); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired Verify() error = %v, want %v", err, ErrExpired)
	}
}

func TestNewGeneratorRejectsWeakSecretAndLifetime(t *testing.T) {
	if _, err := NewGenerator(make([]byte, minimumSecretLength-1), time.Minute); err == nil {
		t.Fatal("NewGenerator() accepted a weak secret")
	}
	if _, err := NewGenerator(make([]byte, minimumSecretLength), time.Duration(0)); err == nil {
		t.Fatal("NewGenerator() accepted a zero lifetime")
	}
}
