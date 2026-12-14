package api

import (
	"encoding/json"
	"net/http"
	"testing"

	leanrein "github.com/tjm8874/LeanRein"
	"github.com/tjm8874/LeanRein/internal/policy"
)

// LeanRein.SSOTIr.editor_changed_iff includes both NULL transitions.
// LeanRein.SSOTIr.editor_epoch_increases and LeanRein.SSOTIr.editor_epoch_nondecreasing
// are tested at -1, 0, +1, +2 through LeanRein.Bridge.chain_editor_guard
// and LeanRein.Bridge.canSetChainEditor_refines.
func TestIssue179EditorParity(t *testing.T) {
	var vectors struct {
		Rows []struct {
			Update, Had, Assigned, Bound, Allow bool
			OldID, NewID, Role, Model, Family   string
			Prev, Next                          int64
		} `json:"editor_vectors"`
	}
	if err := json.Unmarshal(leanrein.OracleVectorsJSON, &vectors); err != nil || len(vectors.Rows) != 78 {
		t.Fatalf("editor vectors: got %d rows, err=%v", len(vectors.Rows), err)
	}
	for _, v := range vectors.Rows {
		got := policy.CanSetChainEditor(v.Update, v.Had, v.Assigned, v.Bound, v.OldID, v.NewID, v.Role, v.Model, v.Family, v.Prev, v.Next)
		if got != v.Allow {
			t.Fatalf("ISSUE_179_EDITOR_PARITY: %+v got %t", v, got)
		}
	}
	rig := newAPITestRig(t)
	for family, want := range map[string]int{"qwen": http.StatusCreated, "other": http.StatusConflict} {
		code, _, _ := rig.callJSON(http.MethodPost, "/api/v1/chains", map[string]any{"lead_model_family": family}, nil)
		if code != want {
			t.Fatalf("family=%s got %d, want %d", family, code, want)
		}
	}
}
