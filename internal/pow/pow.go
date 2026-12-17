package pow

import (
	"errors"
	"fmt"

	"marsh-github/POWProtect/internal/config"
)

type Challenge struct {
	Salt        []byte `json:"salt"`
	Difficulty  uint32 `json:"difficulty"`
	HashLength  uint32 `json:"hash_length"`
	TimeCost    uint32 `json:"time_cost"`
	MemoryKiB   uint32 `json:"memory_kib"`
	Parallelism uint8  `json:"parallelism"`
}

func validateChallenge(challenge Challenge) error {
	maximumHashLength := config.Cfg.HashLength
	minimumSaltLength := config.Cfg.MinimumSaltLength
	maximumSaltLength := config.Cfg.MaximumSaltLength
	maximumTimeCost := config.Cfg.MaximumTimeCost
	maximumMemoryKiB := config.Cfg.MaximumMemoryKiB
	maximumParallelism := config.Cfg.MaximumParallelism
	if len(challenge.Salt) < minimumSaltLength || len(challenge.Salt) > maximumSaltLength {
		return fmt.Errorf("salt length must be between %d and %d bytes", minimumSaltLength, maximumSaltLength)
	}
	if challenge.HashLength == 0 || challenge.HashLength > uint32(maximumHashLength) {
		return fmt.Errorf("hash length must be between 1 and %d bytes", maximumHashLength)
	}
	if challenge.Difficulty == 0 || uint64(challenge.Difficulty) > uint64(challenge.HashLength)*8 {
		return fmt.Errorf("difficulty must be between 1 and %d bits", uint64(challenge.HashLength)*8)
	}
	if challenge.TimeCost == 0 || challenge.TimeCost > uint32(maximumTimeCost) {
		return fmt.Errorf("time cost must be between 1 and %d", maximumTimeCost)
	}
	if challenge.Parallelism == 0 || challenge.Parallelism > uint8(maximumParallelism) {
		return fmt.Errorf("parallelism must be between 1 and %d", maximumParallelism)
	}
	minimumMemory := uint32(8) * uint32(challenge.Parallelism)
	if challenge.MemoryKiB < minimumMemory || challenge.MemoryKiB > uint32(maximumMemoryKiB) {
		return fmt.Errorf("memory must be between %d and %d KiB", minimumMemory, maximumMemoryKiB)
	}
	return nil
}

func invalidChallengeError(err error) error {
	return fmt.Errorf("invalid proof-of-work challenge: %w", err)
}

var errNonceSpaceExhausted = errors.New("proof-of-work nonce space exhausted")
