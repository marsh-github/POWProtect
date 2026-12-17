package proxy

import "crypto/tls"

func transportSecurityConfiguration() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12}
}
