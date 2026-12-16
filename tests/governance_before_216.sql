DROP TRIGGER ai_peer_requires_connector_ins;
CREATE TRIGGER ai_peer_requires_connector_ins
BEFORE INSERT ON principals
WHEN NEW.principal_kind = 'ai_peer'
  AND (
    NEW.connector_id IS NULL
    OR (SELECT enabled FROM peer_connectors WHERE connector_id = NEW.connector_id) IS NOT 1
    OR NEW.trust_zone IS NOT (SELECT trust_zone FROM peer_connectors WHERE connector_id = NEW.connector_id)
  )
BEGIN SELECT RAISE(ABORT, 'ai_peer must bind an enabled peer_connector and inherit its trust_zone'); END;
DROP TRIGGER ai_peer_requires_connector_upd;
CREATE TRIGGER ai_peer_requires_connector_upd
BEFORE UPDATE ON principals
WHEN NEW.principal_kind = 'ai_peer'
  AND (
    NEW.connector_id IS NULL
    OR (SELECT enabled FROM peer_connectors WHERE connector_id = NEW.connector_id) IS NOT 1
    OR NEW.trust_zone IS NOT (SELECT trust_zone FROM peer_connectors WHERE connector_id = NEW.connector_id)
  )
BEGIN SELECT RAISE(ABORT, 'ai_peer must bind an enabled peer_connector and inherit its trust_zone'); END;
DROP TRIGGER acp_owner_must_be_human_ins;
CREATE TRIGGER acp_owner_must_be_human_ins
BEFORE INSERT ON peer_connectors
WHEN NEW.transport = 'official_harness_acp'
  AND (SELECT principal_kind FROM principals WHERE principal_id = NEW.owner_principal_id) IS NOT 'human'
BEGIN SELECT RAISE(ABORT, 'official_harness_acp connector must bind a single human owner_principal_id'); END;
DROP TRIGGER acp_owner_must_be_human_upd;
CREATE TRIGGER acp_owner_must_be_human_upd
BEFORE UPDATE OF owner_principal_id, transport ON peer_connectors
WHEN NEW.transport = 'official_harness_acp'
  AND (SELECT principal_kind FROM principals WHERE principal_id = NEW.owner_principal_id) IS NOT 'human'
BEGIN SELECT RAISE(ABORT, 'official_harness_acp connector must bind a single human owner_principal_id'); END;
DROP TRIGGER ai_peer_no_admin_ins;
CREATE TRIGGER ai_peer_no_admin_ins
BEFORE INSERT ON project_members
WHEN NEW.role IN ('owner','admin')
  AND (SELECT principal_kind FROM principals WHERE principal_id = NEW.principal_id) IS NOT 'human'
BEGIN SELECT RAISE(ABORT, 'non-human principal cannot hold owner or admin role'); END;
DROP TRIGGER ai_peer_no_admin_upd;
CREATE TRIGGER ai_peer_no_admin_upd
BEFORE UPDATE OF role, principal_id ON project_members
WHEN NEW.role IN ('owner','admin')
  AND (SELECT principal_kind FROM principals WHERE principal_id = NEW.principal_id) IS NOT 'human'
BEGIN SELECT RAISE(ABORT, 'non-human principal cannot be promoted to owner or admin'); END;
DROP TRIGGER project_last_owner_guard_upd;
CREATE TRIGGER project_last_owner_guard_upd
BEFORE UPDATE OF role ON project_members
WHEN old.role = 'owner' AND new.role IS NOT 'owner'
  AND (SELECT COUNT(*) FROM project_members WHERE project_id = old.project_id AND role = 'owner') <= 1
BEGIN SELECT RAISE(ABORT, 'cannot demote or revoke last project owner'); END;
DROP TRIGGER project_last_owner_guard_del;
CREATE TRIGGER project_last_owner_guard_del
BEFORE DELETE ON project_members
WHEN old.role = 'owner'
  AND (SELECT COUNT(*) FROM project_members WHERE project_id = old.project_id AND role = 'owner') <= 1
BEGIN SELECT RAISE(ABORT, 'cannot delete last project owner'); END;
