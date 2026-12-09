// Package leanrein embeds the Gate-0-protected canonical SQLite 3 DDL and
// Lean-generated Self-Documented JSON configuration into the static binary.
package leanrein

import _ "embed"

// SchemaSQL is the canonical SQLite 3 kernel schema (51 regular tables,
// 2 trigram FTS5 virtual tables, and 48 invariant triggers).
//
//go:embed db/schema.sql
var SchemaSQL string

// DefaultConfigJSON is the canonical 22-leaf Self-Documented JSON emitted
// directly from spec/LeanRein/ConfigSchema.lean.
//
//go:embed config/default.leanrein.json
var DefaultConfigJSON []byte
