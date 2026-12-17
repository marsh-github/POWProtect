//go:build js && wasm

package main

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"syscall/js"

	"github.com/tobischo/argon2"
)

type challenge struct {
	Salt        []byte
	Difficulty  uint32
	HashLength  uint32
	TimeCost    uint32
	MemoryKiB   uint32
	Parallelism uint8
}

func main() {
	js.Global().Set("powSolve", js.FuncOf(solve))
	js.Global().Set("powVerify", js.FuncOf(verify))
	js.Global().Set("solvePowChallenge", js.FuncOf(solve))
	<-make(chan struct{})
}

func solve(this js.Value, args []js.Value) interface{} {
	if len(args) < 1 || len(args) > 2 && len(args) != 4 {
		return reject(errors.New("powSolve expects a challenge object, optional attempt callback, and optional search lane and count"))
	}

	puzzle, err := challengeFromJS(args[0])
	if err != nil {
		return reject(err)
	}

	var reportAttempt js.Value
	if len(args) >= 2 {
		if args[1].Type() != js.TypeFunction {
			return reject(errors.New("attempt callback must be a function"))
		}
		reportAttempt = args[1]
	}

	start, stride := uint64(0), uint64(1)
	if len(args) == 4 {
		lane, lanes := numberValue(args[2]), numberValue(args[3])
		if args[2].Type() != js.TypeNumber || args[3].Type() != js.TypeNumber || math.IsNaN(lane) || math.IsInf(lane, 0) || math.Trunc(lane) != lane || math.IsNaN(lanes) || math.IsInf(lanes, 0) || math.Trunc(lanes) != lanes || lane < 0 || lanes < 1 || lane >= lanes || lanes > float64(^uint32(0)) {
			return reject(errors.New("search lane must be an integer within the search lane count"))
		}

		start, stride = uint64(lane), uint64(lanes)
	}

	executor := js.FuncOf(func(_ js.Value, promiseArgs []js.Value) interface{} {
		resolve := promiseArgs[0]
		reject := promiseArgs[1]
		go func() {
			for nonce := start; ; {
				hash := hashNonce(puzzle, nonce)
				solved := hasLeadingZeroBits(hash, puzzle.Difficulty)
				if reportAttempt.Type() == js.TypeFunction {
					reportAttempt.Invoke(fmt.Sprintf("Attempt %d: %x\n", nonce, hash))
				}

				if solved {
					resolve.Invoke(nonceString(nonce))
					return
				}

				if nonce > ^uint64(0)-stride {
					reject.Invoke(js.Global().Get("Error").New("proof-of-work nonce space exhausted"))
					return
				}

				nonce += stride
			}
		}()
		return nil
	})
	promise := js.Global().Get("Promise").New(executor)
	executor.Release()
	return promise
}

func verify(this js.Value, args []js.Value) interface{} {
	if len(args) != 2 {
		return reject(errors.New("powVerify expects a challenge object and nonce"))
	}

	puzzle, err := challengeFromJS(args[0])
	if err != nil {
		return reject(err)
	}

	nonce, err := nonceFromJS(args[1])
	if err != nil {
		return reject(err)
	}

	executor := js.FuncOf(func(_ js.Value, promiseArgs []js.Value) interface{} {
		resolve := promiseArgs[0]
		go func() {
			resolve.Invoke(hasLeadingZeroBits(hashNonce(puzzle, nonce), puzzle.Difficulty))
		}()
		return nil
	})
	promise := js.Global().Get("Promise").New(executor)
	executor.Release()
	return promise
}

func reject(err error) js.Value {
	return js.Global().Get("Promise").Call("reject", js.Global().Get("Error").New(err.Error()))
}

func challengeFromJS(value js.Value) (challenge, error) {
	saltText := stringValue(value.Get("salt"))
	if saltText == "" {
		return challenge{}, errors.New("challenge salt is required")
	}

	salt, err := base64.StdEncoding.DecodeString(saltText)
	if err != nil {
		return challenge{}, fmt.Errorf("invalid challenge salt: %w", err)
	}

	puzzle := challenge{
		Salt:        salt,
		Difficulty:  uint32(numberValue(value.Get("difficulty"))),
		HashLength:  uint32(numberValue(value.Get("hash_length"))),
		TimeCost:    uint32(numberValue(value.Get("time_cost"))),
		MemoryKiB:   uint32(numberValue(value.Get("memory_kib"))),
		Parallelism: uint8(numberValue(value.Get("parallelism"))),
	}
	if err := validate(puzzle); err != nil {
		return challenge{}, err
	}

	return puzzle, nil
}

func validate(puzzle challenge) error {
	if len(puzzle.Salt) == 0 {
		return errors.New("salt must not be empty")
	}

	if puzzle.HashLength == 0 || uint64(puzzle.Difficulty) > uint64(puzzle.HashLength)*8 || puzzle.Difficulty == 0 {
		return errors.New("difficulty must be within the configured hash length")
	}

	if puzzle.TimeCost == 0 || puzzle.Parallelism == 0 {
		return errors.New("time cost and parallelism must be positive")
	}

	minimumMemory := uint32(8) * uint32(puzzle.Parallelism)
	if puzzle.MemoryKiB < minimumMemory {
		return fmt.Errorf("memory must be at least %d KiB", minimumMemory)
	}

	return nil
}

func hashNonce(puzzle challenge, nonce uint64) []byte {
	var password [8]byte
	binary.BigEndian.PutUint64(password[:], nonce)
	return argon2.DKey(password[:], puzzle.Salt, puzzle.TimeCost, puzzle.MemoryKiB, puzzle.Parallelism, puzzle.HashLength)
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

func nonceFromJS(value js.Value) (uint64, error) {
	text := value.String()
	if text == "0" {
		return 0, nil
	}

	var nonce uint64
	_, err := fmt.Sscanf(text, "%d", &nonce)
	if err != nil {
		return 0, fmt.Errorf("invalid nonce: %w", err)
	}

	return nonce, nil
}

func nonceString(nonce uint64) string {
	return fmt.Sprintf("%d", nonce)
}

func stringValue(value js.Value) string {
	if value.Type() == js.TypeNull || value.Type() == js.TypeUndefined {
		return ""
	}

	return value.String()
}

func numberValue(value js.Value) float64 {
	if value.Type() == js.TypeNumber {
		return value.Float()
	}

	return 0
}
