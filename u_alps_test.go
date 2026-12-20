// Copyright 2026 uTLS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/refraction-networking/utls/internal/tls13"
	"golang.org/x/crypto/cryptobyte"
)

func TestUTLSReadServerParametersALPS(t *testing.T) {
	codepoints := []struct {
		name      string
		codepoint uint16
	}{
		{"alps_17513", utlsExtensionApplicationSettings},
		{"alps_17613", utlsExtensionApplicationSettingsNew},
	}

	peerSettings := []byte("peer-h2")

	for _, cp := range codepoints {
		t.Run(cp.name, func(t *testing.T) {
			tests := []struct {
				name           string
				appSettings    map[string][]byte
				clientProtocol string
				wantLocal      []byte
				wantErr        string
			}{
				{
					name: "selects_negotiated_alpn",
					appSettings: map[string][]byte{
						"h2":       []byte("client-h2"),
						"http/1.1": []byte("client-h1"),
					},
					clientProtocol: "h2",
					wantLocal:      []byte("client-h2"),
				},
				{
					name: "ignores_empty_key_entry",
					appSettings: map[string][]byte{
						"":         []byte("wrong-empty-key"),
						"h2":       []byte("client-h2"),
						"http/1.1": []byte("client-h1"),
					},
					clientProtocol: "http/1.1",
					wantLocal:      []byte("client-h1"),
				},
				{
					name: "missing_negotiated_protocol",
					appSettings: map[string][]byte{
						"":         []byte("wrong-empty-key"),
						"http/1.1": []byte("client-h1"),
					},
					clientProtocol: "h2",
					wantLocal:      nil,
				},
				{
					name:           "nil_application_settings",
					appSettings:    nil,
					clientProtocol: "h2",
					wantLocal:      nil,
				},
				{
					name: "empty_client_protocol",
					appSettings: map[string][]byte{
						"h2": []byte("client-h2"),
					},
					clientProtocol: "",
					wantErr:        "tls: server sent application settings without ALPN",
				},
			}

			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					conn := &Conn{
						vers:           VersionTLS13,
						clientProtocol: tt.clientProtocol,
						config: &Config{
							ApplicationSettings: tt.appSettings,
						},
					}
					uconn := &UConn{Conn: conn}
					hs := &clientHandshakeStateTLS13{
						c:           conn,
						uconn:       uconn,
						serverHello: &serverHelloMsg{alpnProtocol: ""},
					}
					ee := &encryptedExtensionsMsg{
						alpnProtocol: tt.clientProtocol,
						utls: utlsEncryptedExtensionsMsgExtraFields{
							applicationSettingsCodepoint: cp.codepoint,
							applicationSettings:          peerSettings,
						},
					}

					err := hs.utlsReadServerParameters(ee)
					if tt.wantErr != "" {
						if err == nil || err.Error() != tt.wantErr {
							t.Fatalf("utlsReadServerParameters() error = %v, want %q", err, tt.wantErr)
						}
						return
					}
					if err != nil {
						t.Fatalf("utlsReadServerParameters() unexpected error: %v", err)
					}
					if !bytes.Equal(conn.utls.localApplicationSettings, tt.wantLocal) {
						t.Errorf("localApplicationSettings = %q, want %q", conn.utls.localApplicationSettings, tt.wantLocal)
					}
					if tt.wantLocal == nil && conn.utls.localApplicationSettings != nil {
						t.Errorf("localApplicationSettings = %v, want nil", conn.utls.localApplicationSettings)
					}
					if !bytes.Equal(conn.utls.peerApplicationSettings, peerSettings) {
						t.Errorf("peerApplicationSettings = %q, want %q", conn.utls.peerApplicationSettings, peerSettings)
					}
					if conn.utls.applicationSettingsCodepoint != cp.codepoint {
						t.Errorf("applicationSettingsCodepoint = %d, want %d", conn.utls.applicationSettingsCodepoint, cp.codepoint)
					}
				})
			}
		})
	}
}

type testALPSServerEncryptedExtensionsMsg struct {
	alpnProtocol  string
	alpsCodepoint uint16
	alpsSettings  []byte
}

func (m *testALPSServerEncryptedExtensionsMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint8(typeEncryptedExtensions)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			if len(m.alpnProtocol) > 0 {
				b.AddUint16(extensionALPN)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
							b.AddBytes([]byte(m.alpnProtocol))
						})
					})
				})
			}
			if m.alpsCodepoint != 0 {
				b.AddUint16(m.alpsCodepoint)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddBytes(m.alpsSettings)
				})
			}
		})
	})
	return b.Bytes()
}

func (m *testALPSServerEncryptedExtensionsMsg) unmarshal([]byte) bool {
	return false
}

func alpsTestSpec(alpsExt TLSExtension) *ClientHelloSpec {
	return &ClientHelloSpec{
		TLSVersMin: VersionTLS13,
		TLSVersMax: VersionTLS13,
		CipherSuites: []uint16{
			TLS_AES_128_GCM_SHA256,
			TLS_AES_256_GCM_SHA384,
			TLS_CHACHA20_POLY1305_SHA256,
		},
		CompressionMethods: []uint8{compressionNone},
		Extensions: []TLSExtension{
			&SNIExtension{},
			&SupportedCurvesExtension{Curves: []CurveID{X25519}},
			&SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []SignatureScheme{
				ECDSAWithP256AndSHA256,
				PSSWithSHA256,
				PKCS1WithSHA256,
			}},
			&ALPNExtension{AlpnProtocols: []string{"h2", "http/1.1"}},
			&KeyShareExtension{KeyShares: []KeyShare{{Group: X25519}}},
			&PSKKeyExchangeModesExtension{Modes: []uint8{PskModeDHE}},
			&SupportedVersionsExtension{Versions: []uint16{VersionTLS13}},
			alpsExt,
		},
	}
}

// TestUTLSALPSClientEncryptedExtensions verifies over a full TLS 1.3 handshake
// that the client sends its configured local ALPS settings for the negotiated
// ALPN protocol in its EncryptedExtensions message for both ALPS codepoints.
func TestUTLSALPSClientEncryptedExtensions(t *testing.T) {
	clientSettings := []byte("client-h2")
	serverSettings := []byte("server-h2")

	tests := []struct {
		name      string
		codepoint uint16
		alpsExt   func() TLSExtension
	}{
		{
			name:      "alps_17513",
			codepoint: utlsExtensionApplicationSettings,
			alpsExt: func() TLSExtension {
				return &ApplicationSettingsExtension{SupportedProtocols: []string{"h2"}}
			},
		},
		{
			name:      "alps_17613",
			codepoint: utlsExtensionApplicationSettingsNew,
			alpsExt: func() TLSExtension {
				return &ApplicationSettingsExtensionNew{SupportedProtocols: []string{"h2"}}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, s := localPipe(t)
			defer c.Close()

			serverConfig := testConfigServer.Clone()
			serverConfig.MinVersion = VersionTLS13
			serverConfig.MaxVersion = VersionTLS13
			serverConfig.NextProtos = []string{"h2"}
			serverConfig.SessionTicketsDisabled = true

			clientConfig := &Config{
				ServerName:         "example.golang",
				InsecureSkipVerify: true,
				MinVersion:         VersionTLS13,
				MaxVersion:         VersionTLS13,
				ApplicationSettings: map[string][]byte{
					"h2":       clientSettings,
					"http/1.1": []byte("client-h1"),
				},
			}

			client := UClient(c, clientConfig, HelloCustom)
			if err := client.ApplyPreset(alpsTestSpec(tt.alpsExt())); err != nil {
				s.Close()
				t.Fatalf("ApplyPreset: %v", err)
			}

			type serverResult struct {
				clientEE *utlsClientEncryptedExtensionsMsg
				err      error
			}
			serverDone := make(chan serverResult, 1)

			go func() {
				defer s.Close()
				ctx := context.Background()
				server := Server(s, serverConfig)

				clientHello, _, err := server.readClientHello(ctx)
				if err != nil {
					serverDone <- serverResult{err: fmt.Errorf("readClientHello: %w", err)}
					return
				}
				hs := &serverHandshakeStateTLS13{
					ctx:         ctx,
					c:           server,
					clientHello: clientHello,
				}
				if err := hs.processClientHello(); err != nil {
					serverDone <- serverResult{err: fmt.Errorf("processClientHello: %w", err)}
					return
				}
				if err := hs.checkForResumption(); err != nil {
					serverDone <- serverResult{err: fmt.Errorf("checkForResumption: %w", err)}
					return
				}
				if err := hs.pickCertificate(); err != nil {
					serverDone <- serverResult{err: fmt.Errorf("pickCertificate: %w", err)}
					return
				}

				server.buffering = true
				if err := transcriptMsg(hs.clientHello, hs.transcript); err != nil {
					serverDone <- serverResult{err: fmt.Errorf("transcript ClientHello: %w", err)}
					return
				}
				if _, err := server.writeHandshakeRecord(hs.hello, hs.transcript); err != nil {
					serverDone <- serverResult{err: fmt.Errorf("write ServerHello: %w", err)}
					return
				}
				if err := hs.sendDummyChangeCipherSpec(); err != nil {
					serverDone <- serverResult{err: fmt.Errorf("sendDummyChangeCipherSpec: %w", err)}
					return
				}

				earlySecret := tls13.NewEarlySecret(hs.suite.hash.New, nil)
				hs.handshakeSecret = earlySecret.HandshakeSecret(hs.sharedKey)
				serverSecret := hs.handshakeSecret.ServerHandshakeTrafficSecret(hs.transcript)
				server.setWriteTrafficSecret(hs.suite, QUICEncryptionLevelHandshake, serverSecret)
				clientSecret := hs.handshakeSecret.ClientHandshakeTrafficSecret(hs.transcript)
				if err := server.setReadTrafficSecret(hs.suite, QUICEncryptionLevelHandshake, clientSecret, false); err != nil {
					serverDone <- serverResult{err: fmt.Errorf("setReadTrafficSecret: %w", err)}
					return
				}

				serverEE := &testALPSServerEncryptedExtensionsMsg{
					alpnProtocol:  server.clientProtocol,
					alpsCodepoint: tt.codepoint,
					alpsSettings:  serverSettings,
				}
				if _, err := server.writeHandshakeRecord(serverEE, hs.transcript); err != nil {
					serverDone <- serverResult{err: fmt.Errorf("write EncryptedExtensions: %w", err)}
					return
				}
				if err := hs.sendServerCertificate(); err != nil {
					serverDone <- serverResult{err: fmt.Errorf("sendServerCertificate: %w", err)}
					return
				}

				finished := &finishedMsg{
					verifyData: hs.suite.finishedHash(server.out.trafficSecret, hs.transcript),
				}
				if _, err := server.writeHandshakeRecord(finished, hs.transcript); err != nil {
					serverDone <- serverResult{err: fmt.Errorf("write Finished: %w", err)}
					return
				}

				hs.masterSecret = hs.handshakeSecret.MasterSecret()
				hs.trafficSecret = hs.masterSecret.ClientApplicationTrafficSecret(hs.transcript)
				serverAppSecret := hs.masterSecret.ServerApplicationTrafficSecret(hs.transcript)
				server.setWriteTrafficSecret(hs.suite, QUICEncryptionLevelApplication, serverAppSecret)

				if _, err := server.flush(); err != nil {
					serverDone <- serverResult{err: fmt.Errorf("flush: %w", err)}
					return
				}

				msg, err := server.readHandshake(hs.transcript)
				if err != nil {
					serverDone <- serverResult{err: fmt.Errorf("read client EncryptedExtensions: %w", err)}
					return
				}
				clientEE, ok := msg.(*utlsClientEncryptedExtensionsMsg)
				if !ok {
					serverDone <- serverResult{err: fmt.Errorf("unexpected client message %T", msg)}
					return
				}

				// Compute client Finished only after adding client EncryptedExtensions to the transcript.
				hs.clientFinished = hs.suite.finishedHash(server.in.trafficSecret, hs.transcript)
				if err := hs.readClientFinished(); err != nil {
					serverDone <- serverResult{err: fmt.Errorf("readClientFinished: %w", err)}
					return
				}
				server.isHandshakeComplete.Store(true)

				if _, err := io.WriteString(server, "ok"); err != nil {
					serverDone <- serverResult{err: fmt.Errorf("write app data: %w", err)}
					return
				}
				serverDone <- serverResult{clientEE: clientEE}
			}()

			clientErr := client.Handshake()
			if clientErr == nil {
				buf := make([]byte, 2)
				if _, err := io.ReadFull(client, buf); err != nil {
					clientErr = fmt.Errorf("read app data: %w", err)
				} else if string(buf) != "ok" {
					clientErr = fmt.Errorf("read %q, want %q", buf, "ok")
				}
			}
			if clientErr != nil {
				c.Close()
			}
			res := <-serverDone
			if err := errors.Join(clientErr, res.err); err != nil {
				t.Fatalf("handshake failed: %v", err)
			}

			state := client.ConnectionState()
			if state.NegotiatedProtocol != "h2" {
				t.Errorf("NegotiatedProtocol = %q, want %q", state.NegotiatedProtocol, "h2")
			}
			if !bytes.Equal(state.PeerApplicationSettings, serverSettings) {
				t.Errorf("PeerApplicationSettings = %q, want %q", state.PeerApplicationSettings, serverSettings)
			}
			if res.clientEE.applicationSettingsCodepoint != tt.codepoint {
				t.Errorf("wire client EncryptedExtensions codepoint = %d, want %d", res.clientEE.applicationSettingsCodepoint, tt.codepoint)
			}
			if !bytes.Equal(res.clientEE.applicationSettings, clientSettings) {
				t.Errorf("wire client EncryptedExtensions settings = %q, want %q", res.clientEE.applicationSettings, clientSettings)
			}
		})
	}
}
