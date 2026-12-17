package challenge

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"marsh-github/POWProtect/internal/config"
	"marsh-github/POWProtect/internal/pow"
)

const minimumSecretLength = 32
const signatureDomain = "POWProtect challenge v1\x00"
const clientBindingDomain = "POWProtect challenge client v1\x00"

var (
	ErrInvalidSignature = errors.New("invalid challenge signature")
	ErrExpired          = errors.New("challenge is not currently valid")
	ErrClientMismatch   = errors.New("challenge is bound to a different client")
)

type Challenge struct {
	pow.Challenge
	ClientBinding string `json:"client_binding,omitempty"`
	IssuedAt      int64  `json:"issued_at,string"`
	ExpiresAt     int64  `json:"expires_at,string"`
	Signature     string `json:"signature"`
}

type Parameters struct {
	SaltLength  int
	Difficulty  uint32
	HashLength  uint32
	TimeCost    uint32
	MemoryKiB   uint32
	Parallelism uint8
	Lifetime    time.Duration
}

type Generator struct {
	secret []byte
	params Parameters
	random io.Reader
	now    func() time.Time
}

func NewGenerator(secret []byte, params Parameters) (*Generator, error) {
	if len(secret) < minimumSecretLength {
		return nil, fmt.Errorf("challenge signing secret must be at least %d bytes", minimumSecretLength)
	}
	if err := validateParameters(params); err != nil {
		return nil, err
	}

	return &Generator{
		secret: append([]byte(nil), secret...),
		params: params,
		random: rand.Reader,
		now:    time.Now,
	}, nil
}

func (generator *Generator) Generate() (Challenge, error) {
	return generator.generate("")
}

func (generator *Generator) GenerateForClient(client string) (Challenge, error) {
	if generator == nil {
		return Challenge{}, errors.New("challenge generator must not be nil")
	}
	if client == "" {
		return Challenge{}, errors.New("challenge client must not be empty")
	}
	binding, err := generator.bindClient(client)
	if err != nil {
		return Challenge{}, err
	}
	return generator.generate(binding)
}

func (generator *Generator) generate(clientBinding string) (Challenge, error) {
	var challenge Challenge
	if generator == nil {
		return challenge, errors.New("challenge generator must not be nil")
	}

	challenge.Salt = make([]byte, generator.params.SaltLength)
	if _, err := io.ReadFull(generator.random, challenge.Salt); err != nil {
		return Challenge{}, fmt.Errorf("generate challenge salt: %w", err)
	}
	challenge.Difficulty = generator.params.Difficulty
	challenge.HashLength = generator.params.HashLength
	challenge.TimeCost = generator.params.TimeCost
	challenge.MemoryKiB = generator.params.MemoryKiB
	challenge.Parallelism = generator.params.Parallelism
	challenge.ClientBinding = clientBinding

	now := generator.now()
	challenge.IssuedAt = now.UnixNano()
	expiresAt := now.Add(generator.params.Lifetime)
	if expiresAt.UnixNano() <= challenge.IssuedAt {
		return Challenge{}, errors.New("challenge expiration timestamp overflow")
	}
	challenge.ExpiresAt = expiresAt.UnixNano()

	signature, err := generator.sign(challenge)
	if err != nil {
		return Challenge{}, err
	}
	challenge.Signature = signature
	return challenge, nil
}

func (generator *Generator) Verify(challenge Challenge) error {
	if generator == nil {
		return errors.New("challenge generator must not be nil")
	}
	providedSignature, err := base64.RawURLEncoding.DecodeString(challenge.Signature)
	if err != nil || len(providedSignature) != sha256.Size {
		return ErrInvalidSignature
	}

	expectedSignature, err := generator.sign(challenge)
	if err != nil {
		return err
	}
	expectedBytes, err := base64.RawURLEncoding.DecodeString(expectedSignature)
	if err != nil {
		return fmt.Errorf("decode generated challenge signature: %w", err)
	}
	if !hmac.Equal(providedSignature, expectedBytes) {
		return ErrInvalidSignature
	}

	now := generator.now().UnixNano()
	if challenge.IssuedAt > now || challenge.ExpiresAt <= now || challenge.ExpiresAt <= challenge.IssuedAt {
		return ErrExpired
	}
	return nil
}

func (generator *Generator) VerifySolution(challenge Challenge, nonce uint64) (bool, error) {
	if err := generator.Verify(challenge); err != nil {
		return false, err
	}
	return pow.Verify(challenge.Challenge, nonce)
}

func (generator *Generator) VerifyForClient(challenge Challenge, client string) error {
	if err := generator.Verify(challenge); err != nil {
		return err
	}
	if client == "" || challenge.ClientBinding == "" {
		return ErrClientMismatch
	}
	expectedBinding, err := generator.bindClient(client)
	if err != nil {
		return err
	}
	if !hmac.Equal([]byte(challenge.ClientBinding), []byte(expectedBinding)) {
		return ErrClientMismatch
	}
	return nil
}

func (generator *Generator) VerifySolutionForClient(challenge Challenge, nonce uint64, client string) (bool, error) {
	if err := generator.VerifyForClient(challenge, client); err != nil {
		return false, err
	}
	return pow.Verify(challenge.Challenge, nonce)
}

func (generator *Generator) sign(challenge Challenge) (string, error) {
	payload, err := json.Marshal(struct {
		Salt          []byte `json:"salt"`
		Difficulty    uint32 `json:"difficulty"`
		HashLength    uint32 `json:"hash_length"`
		TimeCost      uint32 `json:"time_cost"`
		MemoryKiB     uint32 `json:"memory_kib"`
		Parallelism   uint8  `json:"parallelism"`
		ClientBinding string `json:"client_binding,omitempty"`
		IssuedAt      int64  `json:"issued_at"`
		ExpiresAt     int64  `json:"expires_at"`
	}{
		Salt:          challenge.Salt,
		Difficulty:    challenge.Difficulty,
		HashLength:    challenge.HashLength,
		TimeCost:      challenge.TimeCost,
		MemoryKiB:     challenge.MemoryKiB,
		Parallelism:   challenge.Parallelism,
		ClientBinding: challenge.ClientBinding,
		IssuedAt:      challenge.IssuedAt,
		ExpiresAt:     challenge.ExpiresAt,
	})
	if err != nil {
		return "", fmt.Errorf("encode challenge for signing: %w", err)
	}

	mac := hmac.New(sha256.New, generator.secret)
	if _, err := mac.Write([]byte(signatureDomain)); err != nil {
		return "", fmt.Errorf("sign challenge: %w", err)
	}
	if _, err := mac.Write(payload); err != nil {
		return "", fmt.Errorf("sign challenge: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func (generator *Generator) bindClient(client string) (string, error) {
	mac := hmac.New(sha256.New, generator.secret)
	if _, err := mac.Write([]byte(clientBindingDomain)); err != nil {
		return "", fmt.Errorf("bind challenge to client: %w", err)
	}
	if _, err := mac.Write([]byte(client)); err != nil {
		return "", fmt.Errorf("bind challenge to client: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func validateParameters(params Parameters) error {
	limits := config.Cfg
	if params.SaltLength < limits.MinimumSaltLength || params.SaltLength > limits.MaximumSaltLength {
		return fmt.Errorf("challenge salt length must be between %d and %d bytes", limits.MinimumSaltLength, limits.MaximumSaltLength)
	}
	if params.HashLength == 0 || uint64(params.HashLength) > uint64(limits.HashLength) {
		return fmt.Errorf("challenge hash length must be between 1 and %d bytes", limits.HashLength)
	}
	if params.Difficulty == 0 || uint64(params.Difficulty) > uint64(params.HashLength)*8 {
		return fmt.Errorf("challenge difficulty must be between 1 and %d bits", uint64(params.HashLength)*8)
	}
	if params.TimeCost == 0 || params.TimeCost > uint32(limits.MaximumTimeCost) {
		return fmt.Errorf("challenge time cost must be between 1 and %d", limits.MaximumTimeCost)
	}
	if params.Parallelism == 0 || int(params.Parallelism) > limits.MaximumParallelism {
		return fmt.Errorf("challenge parallelism must be between 1 and %d", limits.MaximumParallelism)
	}
	minimumMemory := uint32(8) * uint32(params.Parallelism)
	if params.MemoryKiB < minimumMemory || params.MemoryKiB > uint32(limits.MaximumMemoryKiB) {
		return fmt.Errorf("challenge memory must be between %d and %d KiB", minimumMemory, limits.MaximumMemoryKiB)
	}
	if params.Lifetime <= 0 {
		return errors.New("challenge lifetime must be positive")
	}
	return nil
}
