package session

import (
	"context"
	"testing"

	"github.com/tjm8874/LeanRein/internal/store"
)

func TestForkIsolationFrozenShareTombstoneAndTrigram(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if err := st.BootstrapProject(ctx, store.BootstrapParams{ProjectID: "proj-a"}); err != nil {
		t.Fatal(err)
	}
	if err := st.BootstrapProject(ctx, store.BootstrapParams{ProjectID: "proj-b"}); err != nil {
		t.Fatal(err)
	}

	e1, _, err := AppendEvent(ctx, st, "proj-a", "sess-proj-a", "", "user_msg", "量子誤り訂正の境界条件テスト", "owner", 1)
	if err != nil {
		t.Fatal(err)
	}
	e2, _, err := AppendEvent(ctx, st, "proj-a", "sess-proj-a", "", "assistant_msg", "Step 2 確定応答", "principal", 2)
	if err != nil {
		t.Fatal(err)
	}

	// Fork at e2, then append e3 to parent -> child MUST NOT see e3!
	if err := ForkSession(ctx, st, "sess-proj-a", "sess-fork-1", "Forked", e2); err != nil {
		t.Fatal(err)
	}
	e3, _, err := AppendEvent(ctx, st, "proj-a", "sess-proj-a", "", "user_msg", "親セッションの後続秘密イベント", "owner", 3)
	if err != nil {
		t.Fatal(err)
	}

	vis, err := VisibleEvents(ctx, st, "sess-fork-1", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(vis) != 2 || vis[0].EventID != e1 || vis[1].EventID != e2 {
		t.Fatalf("fork point-in-time isolation violated: got %+v", vis)
	}

	// Cross-project share (proj-a -> sess-proj-b) MUST fail composite FK!
	if err := CreateFrozenShare(ctx, st, "sh-cross", "proj-a", "sess-proj-a", "sess-proj-b", "human:owner", e2, []int64{e1}); err == nil {
		t.Fatal("expected cross-project share to be rejected by composite FK")
	}

	// Frozen boundary violation (sharing e3 > frozenMaxEventID e2) MUST fail trigger!
	if err := CreateFrozenShare(ctx, st, "sh-unfrozen", "proj-a", "sess-proj-a", "sess-fork-1", "human:owner", e2, []int64{e3}); err == nil {
		t.Fatal("expected event > frozen_max_event_id to be rejected by topic_share_item_bounds_ins")
	}

	// Valid frozen share + GDPR tombstone irreversibility
	if err := CreateFrozenShare(ctx, st, "sh-ok", "proj-a", "sess-proj-a", "sess-fork-1", "human:owner", e2, []int64{e1}); err != nil {
		t.Fatalf("valid frozen share failed: %v", err)
	}
	if err := DeleteEventWithTombstone(ctx, st, e1); err != nil {
		t.Fatal(err)
	}
	items, err := ListShareItems(ctx, st, "sh-ok")
	if err != nil || len(items) != 1 {
		t.Fatalf("list share items failed: %v", err)
	}
	if items[0].ScrubbedTombstone != 1 || items[0].ExcerptText != "[deleted_by_author]" {
		t.Fatalf("expected scrubbed tombstone, got %+v", items[0])
	}

	// Attempting to resurrect tombstoned excerpt MUST be blocked by SQLite trigger!
	if _, err := st.DB().ExecContext(ctx,
		"UPDATE topic_share_items SET scrubbed_tombstone = 0, excerpt_text = 'restored' WHERE item_id = ?",
		items[0].ItemID,
	); err == nil {
		t.Fatal("expected tombstone resurrection to be blocked by topic_share_item_bounds_upd")
	}

	// Japanese trigram FTS5 search over remaining events
	hits, err := SearchEventsTrigram(ctx, st, "proj-a", `"確定応答"`, 10)
	if err != nil || len(hits) != 1 || hits[0].EventID != e2 {
		t.Fatalf("Japanese trigram search failed: err=%v hits=%+v", err, hits)
	}
}
