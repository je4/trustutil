// Package configs embeds configuration templates and assets.
package configs

import (
	"embed"
	_ "embed"
)

// ConfigFS embeds configuration files such as minivault.toml.
//
//go:embed minivault.toml
var ConfigFS embed.FS
