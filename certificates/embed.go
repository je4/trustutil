// Package certificates embeds test certificate assets for testing and development.
package certificates

import "embed"

// CertFS embeds test certificates and keys (test1.crt, test1.key, test1.pw).
//
//go:embed test1.*
var CertFS embed.FS
