DROP TRIGGER usage_ledger_joint_invariant_guard;
CREATE TRIGGER usage_ledger_joint_invariant_guard
BEFORE UPDATE ON usage_ledger
WHEN NEW.settled_micro_usd < 0
  OR NEW.settled_micro_usd > NEW.reserved_micro_usd
  OR (NEW.state = 'refunded' AND NEW.settled_micro_usd != 0)
  OR EXISTS (SELECT 1 FROM external_effects e WHERE NEW.state = 'refunded' AND e.external_receipt_id IN ('res:' || NEW.reservation_id, 'settled_unknown:' || NEW.reservation_id, 'reconciled:' || NEW.reservation_id)
           AND e.status IN ('confirmed', 'reconcile_required'))
BEGIN
  SELECT RAISE(ABORT, 'usage_ledger joint invariant violation');
END;
DROP TRIGGER usage_ledger_joint_invariant_guard_ins;
CREATE TRIGGER usage_ledger_joint_invariant_guard_ins
BEFORE INSERT ON usage_ledger
WHEN NEW.settled_micro_usd < 0
  OR NEW.settled_micro_usd > NEW.reserved_micro_usd
  OR (NEW.state = 'refunded' AND NEW.settled_micro_usd != 0)
  OR EXISTS (SELECT 1 FROM external_effects e WHERE NEW.state = 'refunded' AND e.external_receipt_id IN ('res:' || NEW.reservation_id, 'settled_unknown:' || NEW.reservation_id, 'reconciled:' || NEW.reservation_id)
           AND e.status IN ('confirmed', 'reconcile_required'))
BEGIN
  SELECT RAISE(ABORT, 'usage_ledger joint invariant violation');
END;
