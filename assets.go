// Package leanrein embeds the Gate-0-protected canonical SQLite 3 DDL,
// Lean-generated Self-Documented JSON configuration, Trust Core path manifest,
// and decoupled ultra-lightweight Web / Mobile PWA assets (<= 200 KB).
package leanrein

import "embed"

// SchemaSQL is the canonical SQLite 3 kernel schema. The generated SQL
// contract specifies the exact table and trigger counts.
//
//go:embed db/schema.sql
var SchemaSQL string

// DefaultConfigJSON is the canonical 22-leaf Self-Documented JSON emitted
// directly from spec/LeanRein/ConfigSchema.lean.
//
//go:embed config/default.leanrein.json
var DefaultConfigJSON []byte

// OracleVectorsJSON contains 480 risk, 36 egress, 78 editor, 52 round,
// 18 recheck, 10 cascade and 12 publication cases
// emitted directly from Lean 4 (`lake exe leanrein-gen --emit-oracle`).
//
//go:embed config/oracle_vectors.leanrein.json
var OracleVectorsJSON []byte

// TrustCorePathsRaw is the canonical Gate 0 protected path list (`ci/trust_core.paths`).
//
//go:embed ci/trust_core.paths
var TrustCorePathsRaw string

// WebPWA holds the decoupled zero-secret Web / Mobile PWA static files (`web/*`).
//
//go:embed web/index.html web/styles.css web/app.js web/manifest.json
var WebPWA embed.FS
