package pow

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"

	"marsh-github/POWProtect/internal/config"
)

func TestSolveReturnsVerifiableNonce(t *testing.T) {
	setTestConfig()
	puzzle := Challenge{
		Salt:        []byte("01234567"),
		Difficulty:  1,
		HashLength:  32,
		TimeCost:    1,
		MemoryKiB:   8,
		Parallelism: 1,
	}

	nonce, solveError := Solve(context.Background(), puzzle)
	if solveError != nil {
		t.Fatalf("Solve() error = %v", solveError)
	}

	valid, verifyError := Verify(puzzle, nonce)
	if verifyError != nil {
		t.Fatalf("Verify() error = %v", verifyError)
	}
	if !valid {
		t.Fatalf("Verify() = false for solver nonce %d", nonce)
	}
}

func TestHashNonceUsesArgon2d(t *testing.T) {
	password := []byte("password")
	challenge := Challenge{
		Salt:        []byte("somesalt"),
		HashLength:  24,
		TimeCost:    1,
		MemoryKiB:   64,
		Parallelism: 1,
	}

	got := hex.EncodeToString(hashNonce(challenge, binary.BigEndian.Uint64(password)))
	const want = "8727405fd07c32c78d64f547f24150d3f2e703a89f981a19"
	if got != want {
		t.Fatalf("hashNonce() = %s, want Argon2d vector %s", got, want)
	}
}

func TestSolveRejectsInvalidChallenge(t *testing.T) {
	setTestConfig()
	_, solveError := Solve(context.Background(), Challenge{})
	if solveError == nil {
		t.Fatal("Solve() accepted an invalid challenge")
	}
}

func TestSolveHonorsCancellation(t *testing.T) {
	setTestConfig()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, solveError := Solve(ctx, Challenge{
		Salt:        []byte("01234567"),
		Difficulty:  1,
		HashLength:  32,
		TimeCost:    1,
		MemoryKiB:   8,
		Parallelism: 1,
	})
	if !errors.Is(solveError, context.Canceled) {
		t.Fatalf("Solve() error = %v, want context.Canceled", solveError)
	}
}

func TestVerifyRejectsNonSolution(t *testing.T) {
	setTestConfig()
	valid, verifyError := Verify(Challenge{
		Salt:        []byte("01234567"),
		Difficulty:  256,
		HashLength:  32,
		TimeCost:    1,
		MemoryKiB:   8,
		Parallelism: 1,
	}, 0)
	if verifyError != nil {
		t.Fatalf("Verify() error = %v", verifyError)
	}
	if valid {
		t.Fatal("Verify() accepted a nonce for a 256-bit challenge")
	}
}

func setTestConfig() {
	config.Cfg = config.Config{
		HashLength:         32,
		MinimumSaltLength:  8,
		MaximumSaltLength:  1024,
		MaximumTimeCost:    10,
		MaximumMemoryKiB:   1 << 20,
		MaximumParallelism: 64,
	}
}

func TestHasLeadingZeroBits(t *testing.T) {
	hash := []byte{0, 0x05}
	if !hasLeadingZeroBits(hash, 11) {
		t.Fatal("hash should satisfy 11 leading zero bits")
	}
	if hasLeadingZeroBits(hash, 14) {
		t.Fatal("hash should not satisfy 14 leading zero bits")
	}
}
