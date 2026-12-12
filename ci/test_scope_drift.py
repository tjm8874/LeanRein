"""Gate 2G — detect changes even when file counts and percentages stay flat."""
from measure_lean_coverage import _classify_candidate_file as classify, compute_scope_drift

control = "internal/run/control.go"
other = "internal/run/loop.go"
config = dict(exclude_globs=[], critical_globs=[control], generated_globs=[])


def check(kind, *, header=False, paths=(control, other), **changes):
    current = config | changes
    baseline = dict(scope_config=config, scope_manifest=[classify(p, False, **config) for p in (control, other)])
    drift = compute_scope_drift([classify(p, header, **current) for p in paths], current, baseline)
    if kind:
        assert kind in {w["kind"] for w in drift["warnings"]}, drift
    else:
        assert drift["status"] == "CLEAN", drift


check(None)
check("critical_scope_swap", critical_globs=[other])
check("dropped_from_critical", critical_globs=[])
check("dropped_from_critical", paths=(other,))
check("excluded_by_config", exclude_globs=["internal/run/**"])
check("reclassified_to_generated", generated_globs=[control])
check("reclassified_to_generated", header=True)
