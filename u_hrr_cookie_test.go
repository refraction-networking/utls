package tls

import "testing"

func TestHRRCookieIndexFirefox(t *testing.T) {
	exts := []TLSExtension{
		&SNIExtension{},
		&SupportedCurvesExtension{},
		&SignatureAlgorithmsExtension{},
		&FakeRecordSizeLimitExtension{},
		&GREASEEncryptedClientHelloExtension{},
	}
	p, err := newPRNG()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		if got := hrrCookieIndex(HelloFirefox_148, exts, p); got != 3 {
			t.Fatalf("firefox: cookie at %d, want 3 (right after signature_algorithms)", got)
		}
	}
}

func TestHRRCookieIndexChrome(t *testing.T) {
	cases := []struct {
		name   string
		exts   []TLSExtension
		lo, hi int
	}{
		{
			name: "grease on both ends",
			exts: []TLSExtension{
				&UtlsGREASEExtension{}, &SNIExtension{}, &ALPNExtension{}, &KeyShareExtension{}, &UtlsGREASEExtension{},
			},
			lo: 1, hi: 4,
		},
		{
			name: "grease, padding and psk tail",
			exts: []TLSExtension{
				&UtlsGREASEExtension{}, &SNIExtension{}, &ALPNExtension{},
				&UtlsGREASEExtension{}, &UtlsPaddingExtension{}, &UtlsPreSharedKeyExtension{},
			},
			lo: 1, hi: 3,
		},
		{
			name: "no grease",
			exts: []TLSExtension{&SNIExtension{}, &ALPNExtension{}},
			lo:   0, hi: 2,
		},
	}
	p, err := newPRNG()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		seen := map[int]bool{}
		for i := 0; i < 2000; i++ {
			got := hrrCookieIndex(HelloChrome_155, c.exts, p)
			if got < c.lo || got > c.hi {
				t.Fatalf("%s: cookie at %d, want within [%d, %d]", c.name, got, c.lo, c.hi)
			}
			seen[got] = true
		}
		if len(seen) != c.hi-c.lo+1 {
			t.Errorf("%s: only %d of %d positions used", c.name, len(seen), c.hi-c.lo+1)
		}
	}
}
