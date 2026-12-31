package store

import (
	"testing"
	"time"
)

// Compare the public report with three SQLite representations of the same
// intermediate rows. Distinct reservations with equal values must survive.
func TestMaterializedUsage260(t *testing.T) {
	s := boundaryStore(t, ":memory:")
	db := s.DB()
	s.NowFunc = func() time.Time { return time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC) }
	seed247(t, db)
	mustExecBoundary(t, db, usageInsert, "second", "reserved", 5, 0)
	mustExecBoundary(t, db, usageInsert, "free", "settled", 5, 0)
	mustExecBoundary(t, db, usageInsert, "otherDay", "reserved", 7, 0)
	mustExecBoundary(t, db, "UPDATE usage_ledger SET accounting_day_utc='2026-12-20' WHERE reservation_id='otherDay'")
	mustExecBoundary(t, db, "UPDATE usage_ledger SET input_units=2,output_units=1")
	const src = `SELECT accounting_day_utc,project_id,settled_micro_usd AS paid,
 CASE state WHEN 'reserved' THEN reserved_micro_usd ELSE 0 END AS held,
 input_units, output_units FROM usage_ledger`
	const totals = `SELECT coalesce(sum(paid),0),coalesce(sum(held),0),coalesce(sum(input_units),0),coalesce(sum(output_units),0)
 FROM intermediate WHERE accounting_day_utc=? AND (?='' OR project_id=?)`
	check := func(prefix string) {
		t.Helper()
		for _, project := range []string{"", "default", "missing"} {
			want, err := s.GetUsageReport(t.Context(), project)
			if err != nil {
				t.Fatal(err)
			}
			if project == "" && (want.SettledMicroUSD != 12 || want.ReservedMicro != 10 || want.InputTokens != 10 || want.OutputTokens != 5) {
				t.Fatal(want)
			}
			got := UsageReport{DayUTC: want.DayUTC}
			if err = db.QueryRow(prefix+totals, want.DayUTC, project, project).Scan(&got.SettledMicroUSD, &got.ReservedMicro, &got.InputTokens, &got.OutputTokens); err != nil || got != want {
				t.Fatal(got, want, err)
			}
		}
	}
	check("WITH intermediate AS (" + src + ") ")
	mustExecBoundary(t, db, "CREATE TEMP VIEW intermediate AS "+src)
	check("")
	mustExecBoundary(t, db, "DROP VIEW intermediate; CREATE TEMP TABLE intermediate AS "+src)
	check("")
}
