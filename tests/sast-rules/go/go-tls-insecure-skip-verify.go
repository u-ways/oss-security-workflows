package main

import "crypto/tls"

func configs() (*tls.Config, *tls.Config) {
	// ruleid: go-tls-insecure-skip-verify
	insecure := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}
	// ok: go-tls-insecure-skip-verify
	secure := &tls.Config{MinVersion: tls.VersionTLS12}
	return insecure, secure
}
