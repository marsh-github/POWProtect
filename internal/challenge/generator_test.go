package challenge

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"marsh-github/POWProtect/internal/config"
	"marsh-github/POWProtect/internal/pow"
)

func TestGeneratorIssuesAndVerifiesStatelessChallenge(t *testing.T) {
	generator := newTestGenerator(t)
	first, err := generator.Generate()
	if err != nil {
		t.Fatalf("Generate() error = %v", err)
	}
	if err := generator.Verify(first); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}

	second, err := generator.Generate()
	if err != nil {
		t.Fatalf("Generate() error = %v", err)
	}
	if string(first.Salt) == string(second.Salt) {
		t.Fatal("Generate() reused the challenge salt")
	}

	encoded, err := json.Marshal(first)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	var decoded Challenge
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	verifier, err := NewGenerator(make([]byte, minimumSecretLength), testParameters())
	if err != nil {
		t.Fatalf("NewGenerator() verifier error = %v", err)
	}
	if err := verifier.Verify(decoded); err != nil {
		t.Fatalf("independent Verify() error = %v", err)
	}

	var browserChallenge map[string]interface{}
	if err := json.Unmarshal(encoded, &browserChallenge); err != nil {
		t.Fatalf("browser JSON parse error = %v", err)
	}
	browserEncoded, err := json.Marshal(browserChallenge)
	if err != nil {
		t.Fatalf("browser JSON marshal error = %v", err)
	}
	var browserDecoded Challenge
	if err := json.Unmarshal(browserEncoded, &browserDecoded); err != nil {
		t.Fatalf("browser round-trip unmarshal error = %v", err)
	}
	if browserDecoded.IssuedAt != first.IssuedAt || browserDecoded.ExpiresAt != first.ExpiresAt {
		t.Fatal("browser JSON round-trip changed challenge timestamps")
	}
	if err := verifier.Verify(browserDecoded); err != nil {
		t.Fatalf("browser round-trip Verify() error = %v", err)
	}

	nonce, err := pow.Solve(t.Context(), first.Challenge)
	if err != nil {
		t.Fatalf("Solve() error = %v", err)
	}
	valid, err := verifier.VerifySolution(decoded, nonce)
	if err != nil {
		t.Fatalf("VerifySolution() error = %v", err)
	}
	if !valid {
		t.Fatal("VerifySolution() rejected a valid proof")
	}
}

func TestGeneratorRejectsChallengeTampering(t *testing.T) {
	generator := newTestGenerator(t)
	challenge, err := generator.Generate()
	if err != nil {
		t.Fatalf("Generate() error = %v", err)
	}
	challenge.Difficulty++

	if err := generator.Verify(challenge); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("Verify() error = %v, want %v", err, ErrInvalidSignature)
	}
}

func TestGeneratorBindsChallengeToClient(t *testing.T) {
	generator := newTestGenerator(t)
	challenge, err := generator.GenerateForClient("198.51.100.7")
	if err != nil {
		t.Fatalf("GenerateForClient() error = %v", err)
	}

	if err := generator.VerifyForClient(challenge, "198.51.100.7"); err != nil {
		t.Fatalf("VerifyForClient() error = %v", err)
	}
	if err := generator.VerifyForClient(challenge, "198.51.100.8"); !errors.Is(err, ErrClientMismatch) {
		t.Fatalf("VerifyForClient() error = %v, want %v", err, ErrClientMismatch)
	}

	challenge.ClientBinding += "tampered"
	if err := generator.VerifyForClient(challenge, "198.51.100.7"); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("VerifyForClient() error = %v, want %v", err, ErrInvalidSignature)
	}
}

func TestGeneratorRejectsExpiredAndFutureChallenges(t *testing.T) {
	generator := newTestGenerator(t)
	challenge, err := generator.Generate()
	if err != nil {
		t.Fatalf("Generate() error = %v", err)
	}

	generator.now = func() time.Time {
		return time.Unix(0, challenge.ExpiresAt)
	}
	if err := generator.Verify(challenge); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired Verify() error = %v, want %v", err, ErrExpired)
	}

	generator.now = func() time.Time {
		return time.Unix(0, challenge.IssuedAt-1)
	}
	if err := generator.Verify(challenge); !errors.Is(err, ErrExpired) {
		t.Fatalf("future Verify() error = %v, want %v", err, ErrExpired)
	}
}

func TestNewGeneratorRejectsWeakSecretAndInvalidParameters(t *testing.T) {
	params := testParameters()
	if _, err := NewGenerator(make([]byte, minimumSecretLength-1), params); err == nil {
		t.Fatal("NewGenerator() accepted a weak secret")
	}

	params.Lifetime = 0
	if _, err := NewGenerator(make([]byte, minimumSecretLength), params); err == nil {
		t.Fatal("NewGenerator() accepted a non-positive lifetime")
	}
}

func newTestGenerator(t *testing.T) *Generator {
	t.Helper()
	params := testParameters()
	generator, err := NewGenerator(make([]byte, minimumSecretLength), params)
	if err != nil {
		t.Fatalf("NewGenerator() error = %v", err)
	}
	return generator
}

func testParameters() Parameters {
	config.Cfg = config.Config{
		HashLength:         32,
		MinimumSaltLength:  8,
		MaximumSaltLength:  1024,
		MaximumTimeCost:    10,
		MaximumMemoryKiB:   1 << 20,
		MaximumParallelism: 64,
	}
	return Parameters{
		SaltLength:  8,
		Difficulty:  1,
		HashLength:  32,
		TimeCost:    1,
		MemoryKiB:   8,
		Parallelism: 1,
		Lifetime:    time.Minute,
	}
}
