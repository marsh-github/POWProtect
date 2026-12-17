package pow

import (
	"context"
	"encoding/binary"
	"fmt"

	"github.com/tobischo/argon2"
)

func Solve(ctx context.Context, challenge Challenge) (uint64, error) {
	if ctx == nil {
		return 0, fmt.Errorf("solve proof of work: context must not be nil")
	}
	if err := validateChallenge(challenge); err != nil {
		return 0, invalidChallengeError(err)
	}

	for nonce := uint64(0); ; nonce++ {
		if err := ctx.Err(); err != nil {
			return 0, fmt.Errorf("solve proof of work: %w", err)
		}

		hash := hashNonce(challenge, nonce)
		if err := ctx.Err(); err != nil {
			return 0, fmt.Errorf("solve proof of work: %w", err)
		}
		if hasLeadingZeroBits(hash, challenge.Difficulty) {
			return nonce, nil
		}
		if nonce == ^uint64(0) {
			return 0, errNonceSpaceExhausted
		}
	}
}

func hashNonce(challenge Challenge, nonce uint64) []byte {
	var password [8]byte
	binary.BigEndian.PutUint64(password[:], nonce)
	return argon2.DKey(password[:], challenge.Salt, challenge.TimeCost, challenge.MemoryKiB, challenge.Parallelism, challenge.HashLength)
}

func hasLeadingZeroBits(hash []byte, difficulty uint32) bool {
	fullZeroBytes := difficulty / 8
	for index := uint32(0); index < fullZeroBytes; index++ {
		if hash[index] != 0 {
			return false
		}
	}
	remainder := difficulty % 8
	if remainder == 0 {
		return true
	}
	return hash[fullZeroBytes]>>(8-remainder) == 0
}
