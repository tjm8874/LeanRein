DROP TRIGGER topic_share_item_bounds_ins;
CREATE TRIGGER topic_share_item_bounds_ins
BEFORE INSERT ON topic_share_items
WHEN NOT EXISTS (SELECT 1 FROM topic_shares ts JOIN events e ON ts.share_id = NEW.share_id
     WHERE (e.event_id = NEW.source_event_id AND (ts.project_id = NEW.project_id AND (e.session_id = ts.source_session_id AND e.event_id <= ts.frozen_max_event_id))))
BEGIN SELECT RAISE(ABORT, 'topic_share_item source_event_id must belong to source_session and be <= frozen_max_event_id'); END;
DROP TRIGGER topic_share_item_bounds_upd;
CREATE TRIGGER topic_share_item_bounds_upd
BEFORE UPDATE OF share_id, project_id, source_event_id, artifact_id, excerpt_text, scrubbed_tombstone ON topic_share_items
WHEN NOT (NEW.scrubbed_tombstone = 1 AND NEW.artifact_id IS NULL
       AND NEW.excerpt_text = '[deleted_by_author]'
       AND NEW.share_id IS OLD.share_id AND NEW.project_id IS OLD.project_id
       AND NEW.source_event_id IS OLD.source_event_id) AND (OLD.scrubbed_tombstone = 1 OR NOT EXISTS (SELECT 1 FROM topic_shares ts JOIN events e ON ts.share_id = NEW.share_id
     WHERE (e.event_id = NEW.source_event_id AND (ts.project_id = NEW.project_id AND (e.session_id = ts.source_session_id AND e.event_id <= ts.frozen_max_event_id)))))
BEGIN SELECT RAISE(ABORT, 'topic_share_item must reference a valid<=frozen_max source_event and tombstones are irreversible'); END;
