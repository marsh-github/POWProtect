package tokens

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const minimumSecretLength = 32
const signatureDomain = "POWProtect authorization token v1\x00"

var (
	ErrInvalidSignature = errors.New("invalid authorization token signature")
	ErrExpired          = errors.New("authorization token is not currently valid")
)

type Parameters struct {
	Lifetime time.Duration
}

type Token struct {
	IssuedAt  int64  `json:"issued_at"`
	ExpiresAt int64  `json:"expires_at"`
	Subject   string `json:"subject,omitempty"`
	Signature string `json:"signature"`
}

type AuthorizationToken = Token

type Generator struct {
	secret []byte
	params Parameters
	now    func() time.Time
}

type Manager = Generator

func NewGenerator(secret []byte, lifetimeOrParameters ...interface{}) (*Generator, error) {
	if len(secret) < minimumSecretLength {
		return nil, fmt.Errorf("authorization token signing secret must be at least %d bytes", minimumSecretLength)
	}

	if len(lifetimeOrParameters) == 0 {
		return nil, errors.New("authorization token lifetime is required")
	}
	var params Parameters
	switch value := lifetimeOrParameters[0].(type) {
	case Parameters:
		params = value
	case time.Duration:
		params.Lifetime = value
	case int:
		params.Lifetime = time.Duration(value) * time.Second
	case int64:
		params.Lifetime = time.Duration(value) * time.Second
	default:
		return nil, fmt.Errorf("unsupported authorization token parameters type %T", value)
	}
	if params.Lifetime <= 0 {
		return nil, errors.New("authorization token lifetime must be positive")
	}
	return &Generator{
		secret: append([]byte(nil), secret...),
		params: params,
		now:    time.Now,
	}, nil
}

func NewTokenGenerator(secret []byte, lifetimeOrParameters ...interface{}) (*Generator, error) {
	return NewGenerator(secret, lifetimeOrParameters...)
}

func New(secret []byte, lifetimeOrParameters ...interface{}) (*Generator, error) {
	return NewGenerator(secret, lifetimeOrParameters...)
}

func Issue(secret []byte, lifetime time.Duration, subject ...string) (Token, error) {
	generator, err := NewGenerator(secret, lifetime)
	if err != nil {
		return Token{}, err
	}
	return generator.Generate(subject...)
}

func Parse(encoded string) (Token, error) {
	return Decode(encoded)
}

func (generator *Generator) Generate(subject ...string) (Token, error) {
	var token Token
	if generator == nil {
		return token, errors.New("authorization token generator must not be nil")
	}
	now := generator.now()
	token.IssuedAt = now.UnixNano()
	expiresAt := now.Add(generator.params.Lifetime)
	if expiresAt.UnixNano() <= token.IssuedAt {
		return Token{}, errors.New("authorization token expiration timestamp overflow")
	}
	token.ExpiresAt = expiresAt.UnixNano()
	if len(subject) > 0 {
		token.Subject = subject[0]
	}
	signature, err := generator.sign(token)
	if err != nil {
		return Token{}, err
	}
	token.Signature = signature
	return token, nil
}

func (generator *Generator) Issue(subject ...string) (Token, error) {
	return generator.Generate(subject...)
}

func (generator *Generator) Verify(token Token) error {
	if generator == nil {
		return errors.New("authorization token generator must not be nil")
	}
	providedSignature, err := base64.RawURLEncoding.DecodeString(token.Signature)
	if err != nil || len(providedSignature) != sha256.Size {
		return ErrInvalidSignature
	}
	expectedSignature, err := generator.sign(token)
	if err != nil {
		return err
	}
	expectedBytes, err := base64.RawURLEncoding.DecodeString(expectedSignature)
	if err != nil {
		return fmt.Errorf("decode generated authorization token signature: %w", err)
	}
	if !hmac.Equal(providedSignature, expectedBytes) {
		return ErrInvalidSignature
	}

	now := generator.now().UnixNano()
	if token.IssuedAt > now || token.ExpiresAt <= now || token.ExpiresAt <= token.IssuedAt {
		return ErrExpired
	}
	return nil
}

func (generator *Generator) Validate(token Token) error {
	return generator.Verify(token)
}

func (generator *Generator) VerifyString(encoded string) error {
	token, err := Decode(encoded)
	if err != nil {
		return ErrInvalidSignature
	}
	return generator.Verify(token)
}

func Encode(token Token) (string, error) {
	payload, err := json.Marshal(token)
	if err != nil {
		return "", fmt.Errorf("encode authorization token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(payload), nil
}

func Decode(encoded string) (Token, error) {
	var token Token
	payload, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return token, fmt.Errorf("decode authorization token: %w", err)
	}
	if err := json.Unmarshal(payload, &token); err != nil {
		return Token{}, fmt.Errorf("decode authorization token: %w", err)
	}
	return token, nil
}

func (token Token) String() string {
	encoded, err := Encode(token)
	if err != nil {
		return ""
	}
	return encoded
}

func (generator *Generator) sign(token Token) (string, error) {
	payload, err := json.Marshal(struct {
		IssuedAt  int64  `json:"issued_at"`
		ExpiresAt int64  `json:"expires_at"`
		Subject   string `json:"subject,omitempty"`
	}{
		IssuedAt:  token.IssuedAt,
		ExpiresAt: token.ExpiresAt,
		Subject:   token.Subject,
	})
	if err != nil {
		return "", fmt.Errorf("encode authorization token for signing: %w", err)
	}
	mac := hmac.New(sha256.New, generator.secret)
	if _, err := mac.Write([]byte(signatureDomain)); err != nil {
		return "", fmt.Errorf("sign authorization token: %w", err)
	}
	if _, err := mac.Write(payload); err != nil {
		return "", fmt.Errorf("sign authorization token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}
