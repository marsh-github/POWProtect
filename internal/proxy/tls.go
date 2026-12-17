package proxy

import "crypto/tls"

func transportSecurityConfiguration(minimumVersion uint16) *tls.Config {
	return &tls.Config{MinVersion: minimumVersion}
}
