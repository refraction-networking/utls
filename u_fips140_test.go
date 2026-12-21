package tls

import (
	"crypto/fips140"
	stdtls "crypto/tls"
	"strings"
	"testing"
)

func TestUTLSPresetFIPS(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("the crypto/tls server refuses non-approved parameters itself in FIPS 140-3 mode")
	}
	tests := []struct {
		name    string
		server  stdtls.Config
		wantErr string
	}{
		{
			name: "TLS12-approved",
			server: stdtls.Config{
				MaxVersion:       stdtls.VersionTLS12,
				CipherSuites:     []uint16{stdtls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
				CurvePreferences: []stdtls.CurveID{stdtls.CurveP256},
			},
		},
		{
			name: "TLS12-ChaCha20",
			server: stdtls.Config{
				MaxVersion:       stdtls.VersionTLS12,
				CipherSuites:     []uint16{stdtls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256},
				CurvePreferences: []stdtls.CurveID{stdtls.CurveP256},
			},
			wantErr: "cipher suite not allowed in FIPS 140-3 mode",
		},
		{
			name: "TLS12-X25519",
			server: stdtls.Config{
				MaxVersion:       stdtls.VersionTLS12,
				CipherSuites:     []uint16{stdtls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
				CurvePreferences: []stdtls.CurveID{stdtls.X25519},
			},
			wantErr: "curve not allowed in FIPS 140-3 mode",
		},
		{
			name: "TLS13-approved-HelloRetryRequest",
			server: stdtls.Config{
				MinVersion:       stdtls.VersionTLS13,
				CurvePreferences: []stdtls.CurveID{stdtls.CurveP256},
			},
		},
		{
			name: "TLS13-X25519",
			server: stdtls.Config{
				MinVersion:       stdtls.VersionTLS13,
				CurvePreferences: []stdtls.CurveID{stdtls.X25519},
			},
			wantErr: "group not allowed in FIPS 140-3 mode",
		},
	}

	runWithFIPSEnabled(t, func(t *testing.T) {
		for i := range tests {
			test := &tests[i]
			t.Run(test.name, func(t *testing.T) {
				serverConfig := test.server.Clone()
				serverConfig.Certificates = []stdtls.Certificate{{
					Certificate: testRSA2048Cert.Certificate,
					PrivateKey:  testRSA2048Cert.PrivateKey,
				}}

				c, s := localPipe(t)
				defer c.Close()
				go func() {
					defer s.Close()
					stdtls.Server(s, serverConfig).Handshake()
				}()

				client := UClient(c, &Config{InsecureSkipVerify: true}, HelloChrome_Auto)
				err := client.Handshake()
				if test.wantErr == "" {
					if err != nil {
						t.Fatalf("handshake failed: %v", err)
					}
					return
				}
				if err == nil {
					t.Fatalf("handshake succeeded with %s, want error containing %q",
						CipherSuiteName(client.ConnectionState().CipherSuite), test.wantErr)
				}
				if !strings.Contains(err.Error(), test.wantErr) {
					t.Fatalf("handshake error = %q, want it to contain %q", err, test.wantErr)
				}
			})
		}
	})
}
