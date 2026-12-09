// Package config provides configuration models and decoders for certificates
// and cryptographic settings compatible with the go.ub.unibas.ch/config ecosystem.
//
// The central type [Certificate] embeds [*crypto/x509.Certificate] and its associated
// private key, supporting multi-format deserialization from raw PEM blocks,
// file paths, or environment variable templates across YAML, TOML, JSON, and plain text formats.
package config
