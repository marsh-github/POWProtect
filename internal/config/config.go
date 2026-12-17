package config

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

type Config struct {
	ProtectionMode                    ProtectionMode `json:"protection_mode"`
	ListenAddress                     string         `json:"listen_address"`
	UpstreamAddress                   string         `json:"upstream_address"`
	RequestsPerSecond                 float64        `json:"requests_per_second"`
	BurstCapacity                     int            `json:"burst_capacity"`
	MaximumBodyBytes                  int64          `json:"maximum_body_bytes"`
	CertificateFile                   string         `json:"certificate_file"`
	PrivateKeyFile                    string         `json:"private_key_file"`
	MinimumTLSVersion                 string         `json:"minimum_tls_version"`
	MaximumBodyBytesLimit             int64          `json:"maximum_body_bytes_limit"`
	MaximumRequestTargetBytes         int64          `json:"maximum_request_target_bytes"`
	MaximumRequestTargetDecodeDepth   int            `json:"maximum_request_target_decode_depth"`
	SuspiciousInputPattern            string         `json:"suspicious_input_pattern"`
	MaximumTrackedClients             int            `json:"maximum_tracked_clients"`
	ClientInactivityLimitSeconds      int64          `json:"client_inactivity_limit_seconds"`
	CleanupRequestCountInterval       uint64         `json:"cleanup_request_count_interval"`
	ReadHeaderTimeoutSeconds          int64          `json:"read_header_timeout_seconds"`
	ReadTimeoutSeconds                int64          `json:"read_timeout_seconds"`
	IdleTimeoutSeconds                int64          `json:"idle_timeout_seconds"`
	MaxHeaderBytes                    int            `json:"max_header_bytes"`
	HashLength                        int            `json:"hash_length"`
	MinimumSaltLength                 int            `json:"minimum_salt_length"`
	MaximumSaltLength                 int            `json:"maximum_salt_length"`
	MaximumTimeCost                   int            `json:"maximum_time_cost"`
	MaximumMemoryKiB                  int            `json:"maximum_memory_kib"`
	MaximumParallelism                int            `json:"maximum_parallelism"`
	ChallengeSaltLength               int            `json:"challenge_salt_length"`
	ChallengeDifficultyBits           uint32         `json:"challenge_difficulty_bits"`
	ChallengeTimeCost                 uint32         `json:"challenge_time_cost"`
	ChallengeMemoryKiB                uint32         `json:"challenge_memory_kib"`
	ChallengeParallelism              uint8          `json:"challenge_parallelism"`
	ChallengeSigningSecret            string         `json:"challenge_signing_secret"`
	ChallengeLifetimeSeconds          int64          `json:"challenge_lifetime_seconds"`
	AuthorizationTokenSecret          string         `json:"authorization_token_secret"`
	AuthorizationTokenLifetimeSeconds int64          `json:"authorization_token_lifetime_seconds"`
	AuthorizationCookieName           string         `json:"authorization_cookie_name"`
	VerificationMaximumBodyBytes      int64          `json:"verification_maximum_body_bytes"`
}

type ProtectionMode string

const (
	ProtectionModeNormal       ProtectionMode = "normal"
	ProtectionModeAlwaysActive ProtectionMode = "always_active"
)

var Cfg Config

type ProxySettings struct {
	ProtectionMode                  ProtectionMode
	ListenAddress                   string
	UpstreamAddress                 *url.URL
	MinimumTLSVersion               uint16
	RequestsPerSecond               float64
	BurstCapacity                   int
	MaximumBodyBytes                int64
	CertificateFile                 string
	PrivateKeyFile                  string
	MaximumRequestTargetBytes       int64
	MaximumRequestTargetDecodeDepth int
	SuspiciousInputPattern          *regexp.Regexp
	MaximumTrackedClients           int
	ClientInactivityLimit           time.Duration
	CleanupRequestCountInterval     uint64
	ReadHeaderTimeout               time.Duration
	ReadTimeout                     time.Duration
	IdleTimeout                     time.Duration
	MaxHeaderBytes                  int
	HashLength                      int
	MinimumSaltLength               int
	MaximumSaltLength               int
	MaximumTimeCost                 int
	MaximumMemoryKiB                int
	MaximumParallelism              int
	ChallengeSaltLength             int
	ChallengeDifficultyBits         uint32
	ChallengeTimeCost               uint32
	ChallengeMemoryKiB              uint32
	ChallengeParallelism            uint8
	ChallengeSigningSecret          string
	ChallengeLifetime               time.Duration
	AuthorizationTokenSecret        string
	AuthorizationTokenLifetime      time.Duration
	AuthorizationCookieName         string
	VerificationMaximumBodyBytes    int64
}

func LoadConfig(path string) error {
	configFile, openError := os.ReadFile(path)
	if openError != nil {
		return fmt.Errorf("read config file %q: %w", path, openError)
	}

	var loadedConfig Config
	if decodeError := json.Unmarshal(configFile, &loadedConfig); decodeError != nil {
		return fmt.Errorf("decode config file %q: %w", path, decodeError)
	}

	Cfg = loadedConfig
	return nil
}

func LoadProxySettings() (ProxySettings, error) {
	if loadError := LoadConfig("config.json"); loadError != nil {
		return ProxySettings{}, loadError
	}

	protectionMode := Cfg.ProtectionMode
	if protectionMode == "" {
		protectionMode = ProtectionModeNormal
	}
	if protectionMode != ProtectionModeNormal && protectionMode != ProtectionModeAlwaysActive {
		return ProxySettings{}, fmt.Errorf("protection_mode must be %q or %q", ProtectionModeNormal, ProtectionModeAlwaysActive)
	}

	upstreamAddress, parseError := url.ParseRequestURI(Cfg.UpstreamAddress)
	if parseError != nil || upstreamAddress.Host == "" || (upstreamAddress.Scheme != "http" && upstreamAddress.Scheme != "https") {
		return ProxySettings{}, fmt.Errorf("upstream_address must be an absolute http or https URL")
	}
	if Cfg.ListenAddress == "" {
		return ProxySettings{}, fmt.Errorf("listen_address must not be empty")
	}
	if Cfg.RequestsPerSecond <= 0 || math.IsNaN(Cfg.RequestsPerSecond) || math.IsInf(Cfg.RequestsPerSecond, 0) {
		return ProxySettings{}, fmt.Errorf("requests_per_second must be a positive number")
	}
	if Cfg.BurstCapacity < 1 {
		return ProxySettings{}, fmt.Errorf("burst_capacity must be a positive integer")
	}
	if Cfg.MaximumBodyBytesLimit < 1 {
		return ProxySettings{}, fmt.Errorf("maximum_body_bytes_limit must be positive")
	}
	if Cfg.MaximumBodyBytes < 1 || Cfg.MaximumBodyBytes > Cfg.MaximumBodyBytesLimit {
		return ProxySettings{}, fmt.Errorf("maximum_body_bytes must be between 1 and %d", Cfg.MaximumBodyBytesLimit)
	}
	if (Cfg.CertificateFile == "") != (Cfg.PrivateKeyFile == "") {
		return ProxySettings{}, fmt.Errorf("certificate_file and private_key_file must both be set or both be empty")
	}
	if Cfg.CertificateFile == "" && !isLoopbackListenAddress(Cfg.ListenAddress) {
		return ProxySettings{}, fmt.Errorf("TLS certificates are required when listen_address is not loopback")
	}
	var minimumTLSVersion uint16
	switch Cfg.MinimumTLSVersion {
	case "1.2":
		minimumTLSVersion = tls.VersionTLS12
	case "1.3":
		minimumTLSVersion = tls.VersionTLS13
	default:
		return ProxySettings{}, fmt.Errorf("minimum_tls_version must be 1.2 or 1.3")
	}
	if Cfg.SuspiciousInputPattern == "" {
		return ProxySettings{}, fmt.Errorf("suspicious_input_pattern must not be empty")
	}
	suspiciousInputPattern, patternError := regexp.Compile(Cfg.SuspiciousInputPattern)
	if patternError != nil {
		return ProxySettings{}, fmt.Errorf("compile suspicious_input_pattern: %w", patternError)
	}
	if Cfg.MaximumRequestTargetBytes < 1 ||
		Cfg.MaximumRequestTargetDecodeDepth < 0 ||
		Cfg.MaximumTrackedClients < 1 ||
		Cfg.ClientInactivityLimitSeconds < 1 ||
		Cfg.CleanupRequestCountInterval < 1 ||
		Cfg.ReadHeaderTimeoutSeconds < 1 ||
		Cfg.ReadTimeoutSeconds < 1 ||
		Cfg.IdleTimeoutSeconds < 1 ||
		Cfg.MaxHeaderBytes < 1 ||
		Cfg.VerificationMaximumBodyBytes < 1 {
		return ProxySettings{}, fmt.Errorf("proxy limit and timeout values must be positive")
	}
	if Cfg.HashLength < 1 ||
		Cfg.MinimumSaltLength < 1 ||
		Cfg.MaximumSaltLength < Cfg.MinimumSaltLength ||
		Cfg.MaximumTimeCost < 1 ||
		uint64(Cfg.MaximumTimeCost) > uint64(^uint32(0)) ||
		Cfg.MaximumMemoryKiB < 1 ||
		uint64(Cfg.MaximumMemoryKiB) > uint64(^uint32(0)) ||
		Cfg.MaximumParallelism < 1 ||
		Cfg.MaximumParallelism > int(^uint8(0)) ||
		uint64(Cfg.HashLength) > uint64(^uint32(0))/8 ||
		Cfg.ChallengeLifetimeSeconds < 1 ||
		Cfg.AuthorizationTokenLifetimeSeconds < 1 ||
		Cfg.ChallengeSaltLength < Cfg.MinimumSaltLength ||
		Cfg.ChallengeSaltLength > Cfg.MaximumSaltLength ||
		Cfg.ChallengeDifficultyBits == 0 ||
		uint64(Cfg.ChallengeDifficultyBits) > uint64(Cfg.HashLength)*8 ||
		Cfg.ChallengeTimeCost == 0 ||
		Cfg.ChallengeTimeCost > uint32(Cfg.MaximumTimeCost) ||
		Cfg.ChallengeMemoryKiB < 8*uint32(Cfg.ChallengeParallelism) ||
		Cfg.ChallengeMemoryKiB > uint32(Cfg.MaximumMemoryKiB) ||
		Cfg.ChallengeParallelism == 0 ||
		int(Cfg.ChallengeParallelism) > Cfg.MaximumParallelism ||
		Cfg.AuthorizationCookieName == "" {
		return ProxySettings{}, fmt.Errorf("proof-of-work limit values must be positive and internally consistent")
	}
	return ProxySettings{
		ProtectionMode:                  protectionMode,
		ListenAddress:                   Cfg.ListenAddress,
		UpstreamAddress:                 upstreamAddress,
		MinimumTLSVersion:               minimumTLSVersion,
		RequestsPerSecond:               Cfg.RequestsPerSecond,
		BurstCapacity:                   Cfg.BurstCapacity,
		MaximumBodyBytes:                Cfg.MaximumBodyBytes,
		CertificateFile:                 Cfg.CertificateFile,
		PrivateKeyFile:                  Cfg.PrivateKeyFile,
		MaximumRequestTargetBytes:       Cfg.MaximumRequestTargetBytes,
		MaximumRequestTargetDecodeDepth: Cfg.MaximumRequestTargetDecodeDepth,
		SuspiciousInputPattern:          suspiciousInputPattern,
		MaximumTrackedClients:           Cfg.MaximumTrackedClients,
		ClientInactivityLimit:           time.Duration(Cfg.ClientInactivityLimitSeconds) * time.Second,
		CleanupRequestCountInterval:     Cfg.CleanupRequestCountInterval,
		ReadHeaderTimeout:               time.Duration(Cfg.ReadHeaderTimeoutSeconds) * time.Second,
		ReadTimeout:                     time.Duration(Cfg.ReadTimeoutSeconds) * time.Second,
		IdleTimeout:                     time.Duration(Cfg.IdleTimeoutSeconds) * time.Second,
		MaxHeaderBytes:                  Cfg.MaxHeaderBytes,
		HashLength:                      Cfg.HashLength,
		MinimumSaltLength:               Cfg.MinimumSaltLength,
		MaximumSaltLength:               Cfg.MaximumSaltLength,
		MaximumTimeCost:                 Cfg.MaximumTimeCost,
		MaximumMemoryKiB:                Cfg.MaximumMemoryKiB,
		MaximumParallelism:              Cfg.MaximumParallelism,
		ChallengeSaltLength:             Cfg.ChallengeSaltLength,
		ChallengeDifficultyBits:         Cfg.ChallengeDifficultyBits,
		ChallengeTimeCost:               Cfg.ChallengeTimeCost,
		ChallengeMemoryKiB:              Cfg.ChallengeMemoryKiB,
		ChallengeParallelism:            Cfg.ChallengeParallelism,
		ChallengeSigningSecret:          Cfg.ChallengeSigningSecret,
		ChallengeLifetime:               time.Duration(Cfg.ChallengeLifetimeSeconds) * time.Second,
		AuthorizationTokenSecret:        Cfg.AuthorizationTokenSecret,
		AuthorizationTokenLifetime:      time.Duration(Cfg.AuthorizationTokenLifetimeSeconds) * time.Second,
		AuthorizationCookieName:         Cfg.AuthorizationCookieName,
		VerificationMaximumBodyBytes:    Cfg.VerificationMaximumBodyBytes,
	}, nil
}

func isLoopbackListenAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
