package config

import (
	"crypto/tls"
	"encoding/json"
	"os"
	"testing"
)

func TestLoadProxySettingsFromConfigFile(t *testing.T) {
	loadedConfig := testConfig()
	loadedConfig.ProtectionMode = ProtectionModeAlwaysActive
	loadedConfig.ListenAddress = ":9000"
	loadedConfig.UpstreamAddress = "https://backend.example"
	loadedConfig.CertificateFile = "server.crt"
	loadedConfig.PrivateKeyFile = "server.key"
	loadedConfig.RequestsPerSecond = 5
	loadedConfig.BurstCapacity = 12
	loadedConfig.MaximumBodyBytes = 2048
	writeConfig(t, loadedConfig)

	settings, loadError := LoadProxySettings()
	if loadError != nil {
		t.Fatalf("LoadProxySettings() error = %v", loadError)
	}
	if settings.ListenAddress != ":9000" || settings.UpstreamAddress.String() != "https://backend.example" {
		t.Fatalf("unexpected addresses: listen=%q upstream=%q", settings.ListenAddress, settings.UpstreamAddress)
	}
	if settings.ProtectionMode != ProtectionModeAlwaysActive {
		t.Fatalf("protection mode = %q, want %q", settings.ProtectionMode, ProtectionModeAlwaysActive)
	}
	if settings.RequestsPerSecond != 5 || settings.BurstCapacity != 12 || settings.MaximumBodyBytes != 2048 {
		t.Fatalf("unexpected limits: %+v", settings)
	}
	if settings.ChallengeDifficultyBits != loadedConfig.ChallengeDifficultyBits ||
		settings.ChallengeMemoryKiB != loadedConfig.ChallengeMemoryKiB ||
		settings.VerificationMaximumBodyBytes != loadedConfig.VerificationMaximumBodyBytes ||
		settings.AuthorizationCookieName != loadedConfig.AuthorizationCookieName ||
		settings.MinimumTLSVersion != tls.VersionTLS12 ||
		settings.SuspiciousInputPattern.String() != loadedConfig.SuspiciousInputPattern {
		t.Fatalf("configurable values were not loaded: %+v", settings)
	}
	if Cfg.ListenAddress != settings.ListenAddress || Cfg.UpstreamAddress != settings.UpstreamAddress.String() {
		t.Fatalf("global config was not loaded: %+v", Cfg)
	}
}

func TestLoadProxySettingsDefaultsProtectionModeToNormal(t *testing.T) {
	loadedConfig := testConfig()
	loadedConfig.ProtectionMode = ""
	writeConfig(t, loadedConfig)

	settings, loadError := LoadProxySettings()
	if loadError != nil {
		t.Fatalf("LoadProxySettings() error = %v", loadError)
	}
	if settings.ProtectionMode != ProtectionModeNormal {
		t.Fatalf("protection mode = %q, want %q", settings.ProtectionMode, ProtectionModeNormal)
	}
}

func TestRepositoryConfigIsCompleteAndValid(t *testing.T) {
	t.Chdir("../..")

	settings, loadError := LoadProxySettings()
	if loadError != nil {
		t.Fatalf("LoadProxySettings() error = %v", loadError)
	}
	if settings.ChallengeDifficultyBits == 0 || settings.SuspiciousInputPattern == nil {
		t.Fatalf("repository config is missing runtime parameters: %+v", settings)
	}
}

func TestLoadProxySettingsRejectsInvalidConfig(t *testing.T) {
	tests := []struct {
		name   string
		update func(*Config)
	}{
		{
			name: "invalid upstream",
			update: func(config *Config) {
				config.UpstreamAddress = "ftp://backend.example"
			},
		},
		{
			name: "non-positive rate",
			update: func(config *Config) {
				config.RequestsPerSecond = 0
			},
		},
		{
			name: "incomplete TLS pair",
			update: func(config *Config) {
				config.CertificateFile = "server.crt"
			},
		},
		{
			name: "public listener without TLS",
			update: func(config *Config) {
				config.ListenAddress = ":8080"
			},
		},
		{
			name: "missing challenge configuration",
			update: func(config *Config) {
				config.ChallengeDifficultyBits = 0
			},
		},
		{
			name: "invalid TLS minimum",
			update: func(config *Config) {
				config.MinimumTLSVersion = "1.1"
			},
		},
		{
			name: "invalid suspicious input pattern",
			update: func(config *Config) {
				config.SuspiciousInputPattern = "("
			},
		},
		{
			name: "invalid protection mode",
			update: func(config *Config) {
				config.ProtectionMode = "sometimes"
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			invalidConfig := testConfig()
			test.update(&invalidConfig)
			writeConfig(t, invalidConfig)

			if _, loadError := LoadProxySettings(); loadError == nil {
				t.Fatal("LoadProxySettings() accepted invalid configuration")
			}
		})
	}
}

func TestLoadConfigRejectsMalformedJSON(t *testing.T) {
	configPath := t.TempDir() + string(os.PathSeparator) + "config.json"
	if writeError := os.WriteFile(configPath, []byte(`{"listen_address":`), 0600); writeError != nil {
		t.Fatalf("write config file: %v", writeError)
	}

	if loadError := LoadConfig(configPath); loadError == nil {
		t.Fatal("LoadConfig() accepted malformed JSON")
	}
}

func testConfig() Config {
	return Config{
		ProtectionMode:                    ProtectionModeNormal,
		ListenAddress:                     "127.0.0.1:8080",
		UpstreamAddress:                   "http://127.0.0.1:8081",
		RequestsPerSecond:                 10,
		BurstCapacity:                     20,
		MaximumBodyBytes:                  1048576,
		MinimumTLSVersion:                 "1.2",
		MaximumBodyBytesLimit:             16777216,
		MaximumRequestTargetBytes:         8192,
		MaximumRequestTargetDecodeDepth:   2,
		SuspiciousInputPattern:            `(?i)(<\s*script\b|javascript\s*:|on[a-z]+\s*=|\.\.[/\\]|%2e%2e|union\s+select|select\b.{0,80}\bfrom\b|(?:^|[\s'"])or\s+['"]?\d+['"]?\s*=\s*['"]?\d+|--(?:\s|$)|/\*|\b(?:sleep|benchmark)\s*\()`,
		MaximumTrackedClients:             10000,
		ClientInactivityLimitSeconds:      600,
		CleanupRequestCountInterval:       128,
		ReadHeaderTimeoutSeconds:          5,
		ReadTimeoutSeconds:                30,
		IdleTimeoutSeconds:                60,
		MaxHeaderBytes:                    1048576,
		HashLength:                        32,
		MinimumSaltLength:                 8,
		MaximumSaltLength:                 1024,
		MaximumTimeCost:                   10,
		MaximumMemoryKiB:                  1048576,
		MaximumParallelism:                64,
		ChallengeSaltLength:               8,
		ChallengeDifficultyBits:           20,
		ChallengeTimeCost:                 1,
		ChallengeMemoryKiB:                65536,
		ChallengeParallelism:              1,
		ChallengeLifetimeSeconds:          60,
		AuthorizationTokenLifetimeSeconds: 600,
		AuthorizationCookieName:           "pow_authorization",
		VerificationMaximumBodyBytes:      16384,
	}
}

func writeConfig(t *testing.T, config Config) {
	t.Helper()
	contents, marshalError := json.Marshal(config)
	if marshalError != nil {
		t.Fatalf("marshal config: %v", marshalError)
	}
	writeConfigFile(t, string(contents))
}

func writeConfigFile(t *testing.T, contents string) {
	t.Helper()
	t.Chdir(t.TempDir())
	if writeError := os.WriteFile("config.json", []byte(contents), 0600); writeError != nil {
		t.Fatalf("write config file: %v", writeError)
	}
}
