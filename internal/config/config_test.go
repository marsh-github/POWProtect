package config

import (
	"os"
	"testing"
)

func TestLoadProxySettingsFromConfigFile(t *testing.T) {
	writeConfigFile(t, `{
		"listen_address": ":9000",
		"upstream_address": "https://backend.example",
		"requests_per_second": 5,
		"burst_capacity": 12,
		"maximum_body_bytes": 2048,
		"certificate_file": "",
		"private_key_file": ""
	}`)

	settings, loadError := LoadProxySettings()
	if loadError != nil {
		t.Fatalf("LoadProxySettings() error = %v", loadError)
	}
	if settings.ListenAddress != ":9000" || settings.UpstreamAddress.String() != "https://backend.example" {
		t.Fatalf("unexpected addresses: listen=%q upstream=%q", settings.ListenAddress, settings.UpstreamAddress)
	}
	if settings.RequestsPerSecond != 5 || settings.BurstCapacity != 12 || settings.MaximumBodyBytes != 2048 {
		t.Fatalf("unexpected limits: %+v", settings)
	}
	if Cfg.ListenAddress != settings.ListenAddress || Cfg.UpstreamAddress != settings.UpstreamAddress.String() {
		t.Fatalf("global config was not loaded: %+v", Cfg)
	}
}

func TestLoadProxySettingsRejectsInvalidConfig(t *testing.T) {
	tests := []struct {
		name   string
		config string
	}{
		{
			name:   "invalid upstream",
			config: `{"listen_address":":8080","upstream_address":"ftp://backend.example","requests_per_second":10,"burst_capacity":20,"maximum_body_bytes":1048576}`,
		},
		{
			name:   "non-positive rate",
			config: `{"listen_address":":8080","upstream_address":"http://127.0.0.1:8081","requests_per_second":0,"burst_capacity":20,"maximum_body_bytes":1048576}`,
		},
		{
			name:   "incomplete TLS pair",
			config: `{"listen_address":":8080","upstream_address":"http://127.0.0.1:8081","requests_per_second":10,"burst_capacity":20,"maximum_body_bytes":1048576,"certificate_file":"server.crt"}`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			writeConfigFile(t, test.config)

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

func writeConfigFile(t *testing.T, contents string) {
	t.Helper()
	t.Chdir(t.TempDir())
	if writeError := os.WriteFile("config.json", []byte(contents), 0600); writeError != nil {
		t.Fatalf("write config file: %v", writeError)
	}
}
