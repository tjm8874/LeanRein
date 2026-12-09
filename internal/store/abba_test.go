package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// TestGate4SQLiteWriterAndTrigramFTS5ABBA runs an interleaved A-B-B-A (N=4 >= 3)
// statistical benchmark comparing unbatched single-statement transactions (A) vs
// LeanRein's single-writer batched Tx + Japanese trigram FTS5 pipeline (B) (§8.2 Gate 4).
func TestGate4SQLiteWriterAndTrigramFTS5ABBA(t *testing.T) {
	ctx := context.Background()
	const rounds = 4
	const batchEvents = 40

	runVariant := func(batched bool) time.Duration {
		st, err := Open(filepath.Join(t.TempDir(), "abba.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		if err := st.BootstrapProject(ctx, BootstrapParams{ProjectID: "abba"}); err != nil {
			t.Fatal(err)
		}

		t0 := time.Now()
		if batched {
			if err := st.WithWriteTx(ctx, func(tx *sql.Tx) error {
				for i := 0; i < batchEvents; i++ {
					txt := fmt.Sprintf("LeanRein 形式検証トリグラム計測ステップ %d", i)
					if _, e := tx.ExecContext(ctx,
						`INSERT INTO events(session_id, run_id, turn_seq, kind, parts_json, text_content, created_at)
						 VALUES ('sess-abba', NULL, ?, 'assistant_msg', '[]', ?, ?)`,
						i, txt, int64(1700000000+i),
					); e != nil {
						return e
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		} else {
			for i := 0; i < batchEvents; i++ {
				if err := st.WithWriteTx(ctx, func(tx *sql.Tx) error {
					txt := fmt.Sprintf("LeanRein 形式検証トリグラム計測ステップ %d", i)
					_, e := tx.ExecContext(ctx,
						`INSERT INTO events(session_id, run_id, turn_seq, kind, parts_json, text_content, created_at)
						 VALUES ('sess-abba', NULL, ?, 'assistant_msg', '[]', ?, ?)`,
						i, txt, int64(1700000000+i),
					)
					return e
				}); err != nil {
					t.Fatal(err)
				}
			}
		}

		var hits int
		if err := st.DB().QueryRowContext(ctx,
			`SELECT COUNT(*) FROM events_fts WHERE events_fts MATCH '"トリグラム計測"'`,
		).Scan(&hits); err != nil || hits != batchEvents {
			t.Fatalf("trigram FTS5 mismatch: hits=%d err=%v", hits, err)
		}
		return time.Since(t0)
	}

	// Warmup
	_ = runVariant(false)
	_ = runVariant(true)

	var sumA, sumB time.Duration
	for r := 0; r < rounds; r++ {
		// Interleaved A - B - B - A order cancels thermal/clock drift
		a1 := runVariant(false)
		b1 := runVariant(true)
		b2 := runVariant(true)
		a2 := runVariant(false)
		sumA += a1 + a2
		sumB += b1 + b2
	}
	meanA := float64(sumA.Microseconds()) / float64(rounds*2)
	meanB := float64(sumB.Microseconds()) / float64(rounds*2)
	t.Logf("[Gate 4 ABBA N=%d] unbatched_A=%.1f us vs single_writer_batched_B=%.1f us (speedup=%.2fx)",
		rounds, meanA, meanB, meanA/meanB)
	if meanB > meanA*1.10 {
		t.Fatalf("Gate 4 ABBA regression: batched single-writer %.1fus > unbatched %.1fus", meanB, meanA)
	}
}
