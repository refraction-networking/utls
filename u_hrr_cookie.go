package tls

// hrrCookieIndex returns where a cookie extension should be inserted into exts
// when a HelloRetryRequest asks for one and the spec did not carry a
// CookieExtension of its own.
//
// Browsers do not agree on this, so the position follows the parroted client:
//
//   - Firefox (NSS) puts the cookie directly after signature_algorithms.
//   - Chrome (BoringSSL) permutes the cookie along with the other extensions,
//     so it can land anywhere between the leading and the trailing GREASE.
//
// Every other client gets the Chrome rule. A leading GREASE extension and the
// fixed tail (trailing GREASE, padding, pre_shared_key) are never displaced.
func hrrCookieIndex(id ClientHelloID, exts []TLSExtension, p *prng) int {
	if id.Client == helloFirefox {
		for i, ext := range exts {
			if _, ok := ext.(*SignatureAlgorithmsExtension); ok {
				return i + 1
			}
		}
	}

	lo := 0
	if len(exts) > 0 {
		if _, ok := exts[0].(*UtlsGREASEExtension); ok {
			lo = 1
		}
	}
	hi := len(exts)
	for hi > lo {
		switch exts[hi-1].(type) {
		case PreSharedKeyExtension, *UtlsPaddingExtension:
			hi--
			continue
		case *UtlsGREASEExtension:
			hi--
		}
		break
	}
	// any index in [lo, hi] keeps the head and the tail in place
	return lo + p.Intn(hi-lo+1)
}
