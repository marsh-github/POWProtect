package config

import (
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"os"
)

const maximumBodyBytesLimit = 16 << 20

type Config struct {
	ListenAddress     string  `json:"listen_address"`
	UpstreamAddress   string  `json:"upstream_address"`
	RequestsPerSecond float64 `json:"requests_per_second"`
	BurstCapacity     int     `json:"burst_capacity"`
	MaximumBodyBytes  int64   `json:"maximum_body_bytes"`
	CertificateFile   string  `json:"certificate_file"`
	PrivateKeyFile    string  `json:"private_key_file"`
}

var Cfg Config

type ProxySettings struct {
	ListenAddress     string
	UpstreamAddress   *url.URL
	RequestsPerSecond float64
	BurstCapacity     int
	MaximumBodyBytes  int64
	CertificateFile   string
	PrivateKeyFile    string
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
	if Cfg.MaximumBodyBytes < 1 || Cfg.MaximumBodyBytes > maximumBodyBytesLimit {
		return ProxySettings{}, fmt.Errorf("maximum_body_bytes must be between 1 and %d", maximumBodyBytesLimit)
	}
	if (Cfg.CertificateFile == "") != (Cfg.PrivateKeyFile == "") {
		return ProxySettings{}, fmt.Errorf("certificate_file and private_key_file must both be set or both be empty")
	}

	return ProxySettings{
		ListenAddress:     Cfg.ListenAddress,
		UpstreamAddress:   upstreamAddress,
		RequestsPerSecond: Cfg.RequestsPerSecond,
		BurstCapacity:     Cfg.BurstCapacity,
		MaximumBodyBytes:  Cfg.MaximumBodyBytes,
		CertificateFile:   Cfg.CertificateFile,
		PrivateKeyFile:    Cfg.PrivateKeyFile,
	}, nil
}
