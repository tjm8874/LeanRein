-- ============================================================================
-- LeanRein v0.9.5 — Canonical SQLite 3 Schema & Invariant Triggers (SSOT)
-- ============================================================================
-- Target Drivers : modernc.org/sqlite v1.64+ (default, CGO_ENABLED=0)
--                  github.com/ncruces/go-sqlite3 v0.38+ (fallback build-tag;
--                  call sqlite3.AutoExtension(fts5.Register) before open)
-- Counts         : 52 regular tables + 2 FTS5 virtual tables (62 sqlite_master)
--                  61 triggers
-- Verification   : python3 tests/sqlite_adversarial_test.py
-- ============================================================================

PRAGMA foreign_keys = ON; -- 全DB接続オープン時およびマイグレーション時に PRAGMA foreign_keys == 1 を必須検証

CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL);

-- 0. 主体台帳 ＆ AIピア接続台帳（H1: transport×trust_zone 厳格拘束、H10: official_harness_acp 1人1垢拘束）
CREATE TABLE principals (
  principal_id        TEXT PRIMARY KEY, -- 例: 'human:tsg', 'agent:astra', 'agent:grok', 'system:core'
  principal_kind      TEXT NOT NULL CHECK (principal_kind IN ('human','ai_peer','system')),
  display_name        TEXT NOT NULL,
  connector_id        TEXT,
  trust_zone          TEXT NOT NULL DEFAULT 'loopback' CHECK (trust_zone IN ('loopback','trusted_lan','external_cloud')),
  created_at          INTEGER NOT NULL
);

CREATE TABLE peer_connectors (
  connector_id        TEXT PRIMARY KEY,
  vendor              TEXT NOT NULL,
  transport           TEXT NOT NULL CHECK (transport IN ('vendor_api','a2a','signed_gateway','local','official_harness_acp')),
  auth_kind           TEXT NOT NULL CHECK (auth_kind IN ('api_key','oauth2','mtls','hmac','vendor_cli_login','none_loopback')),
  credential_ref      TEXT NOT NULL,
  owner_principal_id  TEXT REFERENCES principals(principal_id),
  agent_card_url      TEXT,
  agent_card_jws_kid  TEXT,
  model_family        TEXT NOT NULL, -- 例: 'grok', 'gpt', 'gemini', 'claude', 'qwen'
  trust_zone          TEXT NOT NULL CHECK (trust_zone IN ('loopback','trusted_lan','external_cloud')),
  tos_review_ref      TEXT NOT NULL,
  rpm_limit           INTEGER NOT NULL DEFAULT 60,
  daily_micro_usd_cap INTEGER NOT NULL DEFAULT 2000000,
  enabled             INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  created_at          INTEGER NOT NULL,
  CHECK (
       (transport IN ('vendor_api','a2a')   AND trust_zone = 'external_cloud')
    OR (transport = 'official_harness_acp'  AND trust_zone = 'external_cloud' AND owner_principal_id IS NOT NULL AND auth_kind = 'vendor_cli_login')
    OR (transport = 'signed_gateway'        AND trust_zone IN ('trusted_lan','external_cloud'))
    OR (transport = 'local'                 AND trust_zone IN ('loopback','trusted_lan'))
  ),
  CHECK (trust_zone != 'loopback' OR auth_kind = 'none_loopback')
);

-- 1. プロジェクト（H17: レビュー能力保護のPR上限付き）＆ メンバーシップ
CREATE TABLE projects (
  id                             TEXT PRIMARY KEY,
  name                           TEXT NOT NULL,
  root_path                      TEXT NOT NULL UNIQUE,
  inference_egress               TEXT NOT NULL CHECK (inference_egress IN ('loopback_only','trusted_lan_only','cloud_allowed')),
  channel_connector_egress       TEXT NOT NULL CHECK (channel_connector_egress IN ('none','allowlisted','standard')),
  project_daily_budget_micro_usd INTEGER NOT NULL DEFAULT 5000000,
  max_open_agent_prs             INTEGER NOT NULL DEFAULT 3 CHECK (max_open_agent_prs >= 1),
  max_agent_prs_per_day          INTEGER NOT NULL DEFAULT 5 CHECK (max_agent_prs_per_day >= 1),
  config_sha256                  TEXT NOT NULL,
  created_at                     INTEGER NOT NULL
);

CREATE TABLE project_members (
  project_id          TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  principal_id        TEXT NOT NULL REFERENCES principals(principal_id),
  role                TEXT NOT NULL CHECK (role IN ('owner','admin','member','reviewer','viewer','revoked')),
  joined_at           INTEGER NOT NULL,
  revoked_at          INTEGER,
  PRIMARY KEY (project_id, principal_id)
);

-- 2. AgentProfile ＆ セッション
CREATE TABLE agent_profiles (
  id                  TEXT NOT NULL,
  version             INTEGER NOT NULL,
  display_name        TEXT NOT NULL,
  system_prompt       TEXT NOT NULL,
  memory_scope        TEXT NOT NULL DEFAULT 'profile_project' CHECK (memory_scope IN ('profile_project','profile_global')),
  voice_avatar_json   TEXT NOT NULL DEFAULT '{}',
  allowed_tools_json  TEXT NOT NULL DEFAULT '[]',
  created_at          INTEGER NOT NULL,
  PRIMARY KEY (id, version)
);

CREATE TABLE sessions (
  id                  TEXT PRIMARY KEY,
  project_id          TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  space_kind          TEXT NOT NULL DEFAULT 'personal_dm' CHECK (space_kind IN ('personal_dm','shared_channel','automation_run')),
  owner_principal_id  TEXT NOT NULL REFERENCES principals(principal_id),
  profile_id          TEXT NOT NULL DEFAULT 'default',
  profile_version     INTEGER NOT NULL DEFAULT 1,
  parent_session_id   TEXT REFERENCES sessions(id) ON DELETE SET NULL,
  forked_at_event_id  INTEGER,
  title               TEXT NOT NULL,
  created_at          INTEGER NOT NULL,
  updated_at          INTEGER NOT NULL,
  UNIQUE (id, project_id),
  FOREIGN KEY (profile_id, profile_version) REFERENCES agent_profiles(id, version)
);

-- 3. 協業空間メンバー（INSERT/UPDATE 両面で肯定形 NOT EXISTS 所属確認・2軸Egress確認・ACP worktree禁止）
CREATE TABLE space_members (
  session_id          TEXT NOT NULL,
  project_id          TEXT NOT NULL,
  principal_id        TEXT NOT NULL REFERENCES principals(principal_id),
  collab_role         TEXT NOT NULL CHECK (collab_role IN ('lead_editor','reviewer','observer')),
  editor_mode         TEXT NOT NULL DEFAULT 'none' CHECK (editor_mode IN ('none','artifact_only','workspace_worktree')),
  consent_external_ai INTEGER NOT NULL DEFAULT 0 CHECK (consent_external_ai IN (0,1)),
  joined_at           INTEGER NOT NULL,
  PRIMARY KEY (session_id, principal_id),
  FOREIGN KEY (session_id, project_id) REFERENCES sessions(id, project_id) ON DELETE CASCADE,
  CHECK ((collab_role = 'lead_editor' AND editor_mode IN ('artifact_only','workspace_worktree'))
      OR (collab_role != 'lead_editor' AND editor_mode = 'none'))
);
CREATE UNIQUE INDEX idx_one_lead_editor_per_space
ON space_members(session_id) WHERE collab_role = 'lead_editor';

-- space_member_guard_ins / _upd & revoke_cascades_space_members emitted below in BEGIN LEAN-GENERATED SSOT TRIGGERS (#174)

-- 4. 協業チェーン（H6: lead_editor 一致＆交代時は epoch を1以上増加、同一責任者なら非減少。NULL への変更と NULL からの任命も交代、Astra P1: 未精算 reserved_micro_usd 合算上限）＆ ラウンド名簿固定
CREATE TABLE collab_chains (
  chain_id                 TEXT PRIMARY KEY,
  session_id               TEXT NOT NULL,
  project_id               TEXT NOT NULL,
  stage                    TEXT NOT NULL CHECK (stage IN ('scouting','drafting','parallel_review','synthesizing','gate_verifying','waiting_human_checkpoint','completed','aborted')),
  lead_editor_principal_id TEXT REFERENCES principals(principal_id),
  lead_model_family        TEXT NOT NULL,
  editor_epoch             INTEGER NOT NULL DEFAULT 1 CHECK (editor_epoch >= 1),
  current_round_no         INTEGER NOT NULL DEFAULT 1 CHECK (current_round_no >= 1),
  target_ref               TEXT NOT NULL DEFAULT '',
  hop_count                INTEGER NOT NULL DEFAULT 0 CHECK (hop_count >= 0 AND hop_count <= max_collab_hops),
  max_collab_hops          INTEGER NOT NULL DEFAULT 3 CHECK (max_collab_hops >= 1),
  chain_budget_micro_usd   INTEGER NOT NULL DEFAULT 1000000 CHECK (chain_budget_micro_usd >= 0),
  reserved_micro_usd       INTEGER NOT NULL DEFAULT 0 CHECK (reserved_micro_usd >= 0),
  spent_micro_usd          INTEGER NOT NULL DEFAULT 0 CHECK (spent_micro_usd >= 0),
  stop_reason              TEXT,
  created_at               INTEGER NOT NULL,
  updated_at               INTEGER NOT NULL,
  FOREIGN KEY (session_id, project_id) REFERENCES sessions(id, project_id) ON DELETE CASCADE,
  CHECK (spent_micro_usd + reserved_micro_usd <= chain_budget_micro_usd)
);

CREATE TABLE collab_rounds (
  chain_id                 TEXT NOT NULL REFERENCES collab_chains(chain_id) ON DELETE CASCADE,
  round_no                 INTEGER NOT NULL CHECK (round_no >= 1),
  target_sha256            TEXT NOT NULL,
  lead_principal_id        TEXT NOT NULL REFERENCES principals(principal_id),
  lead_model_family        TEXT NOT NULL,
  required_reviewers_json  TEXT NOT NULL CHECK (length(required_reviewers_json) > 2),
  min_distinct_families    INTEGER NOT NULL DEFAULT 2 CHECK (min_distinct_families >= 2),
  created_at               INTEGER NOT NULL,
  PRIMARY KEY (chain_id, round_no),
  UNIQUE (chain_id, round_no, target_sha256)
);

CREATE TABLE run_model_families (
  chain_id      TEXT NOT NULL REFERENCES collab_chains(chain_id) ON DELETE CASCADE,
  principal_id  TEXT NOT NULL REFERENCES principals(principal_id),
  model_family  TEXT NOT NULL,
  endpoint_id   TEXT NOT NULL,
  PRIMARY KEY (chain_id, principal_id)
);

-- Round creation and immutability are checked in the generated trigger block (#183).

-- 5. Run（taint_class 分離［H3］）＆ Step スナップショット巻き戻し（H14）＆ ホップ台帳・モデル系列拘束査読票（H5）
CREATE TABLE runs (
  run_id                  TEXT PRIMARY KEY,
  session_id              TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  parent_run_id           TEXT REFERENCES runs(run_id) ON DELETE SET NULL,
  chain_id                TEXT REFERENCES collab_chains(chain_id) ON DELETE SET NULL,
  role                    TEXT NOT NULL DEFAULT 'main' CHECK (role IN ('main','subagent')),
  requester_principal_id  TEXT NOT NULL REFERENCES principals(principal_id),
  approver_principal_id   TEXT REFERENCES principals(principal_id),
  connector_id            TEXT,
  billing_project_id      TEXT NOT NULL REFERENCES projects(id),
  automation_id           TEXT,
  idempotency_key         TEXT NOT NULL,
  request_sha256          TEXT NOT NULL,
  profile_id              TEXT NOT NULL,
  profile_version         INTEGER NOT NULL,
  plugin_pins_json        TEXT NOT NULL DEFAULT '{}',
  tainted                 INTEGER NOT NULL DEFAULT 0 CHECK (tainted IN (0,1)),
  taint_class             TEXT NOT NULL DEFAULT 'none' CHECK (taint_class IN ('none','repo_pinned','external')),
  human_takeover          INTEGER NOT NULL DEFAULT 0 CHECK (human_takeover IN (0,1)),
  status                  TEXT NOT NULL CHECK (status IN ('queued','running','waiting_approval','waiting_human_browser','reconcile_required','completed','cancelled','failed')),
  stop_reason             TEXT,
  max_budget_micro_usd    INTEGER,
  worktree_path           TEXT,
  loop_state_json         TEXT NOT NULL DEFAULT '{}',
  last_heartbeat_at       INTEGER,
  started_at              INTEGER NOT NULL,
  finished_at             INTEGER,
  UNIQUE (requester_principal_id, session_id, idempotency_key),
  FOREIGN KEY (profile_id, profile_version) REFERENCES agent_profiles(id, version),
  CHECK ((tainted = 0 AND taint_class = 'none') OR (tainted = 1 AND taint_class IN ('repo_pinned','external')))
);
CREATE INDEX idx_runs_session ON runs(session_id, started_at);

-- J8: Run の Taint 単調昇格強制 (none < repo_pinned < external)
CREATE TRIGGER runs_taint_monotonic
BEFORE UPDATE OF tainted, taint_class ON runs
WHEN (CASE NEW.taint_class WHEN 'none' THEN 0 WHEN 'repo_pinned' THEN 1 ELSE 2 END)
   < (CASE OLD.taint_class WHEN 'none' THEN 0 WHEN 'repo_pinned' THEN 1 ELSE 2 END)
BEGIN SELECT RAISE(ABORT, 'runs.taint_class can only escalate monotonically'); END;

CREATE TABLE step_snapshots (
  run_id      TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
  step_no     INTEGER NOT NULL CHECK (step_no >= 0),
  tree_sha    TEXT NOT NULL,
  env_blob_id TEXT,
  created_at  INTEGER NOT NULL,
  PRIMARY KEY (run_id, step_no)
);

CREATE TABLE collab_hops (
  chain_id               TEXT NOT NULL REFERENCES collab_chains(chain_id) ON DELETE CASCADE,
  hop_no                 INTEGER NOT NULL CHECK (hop_no >= 1),
  round_no               INTEGER NOT NULL CHECK (round_no >= 1),
  editor_epoch           INTEGER NOT NULL CHECK (editor_epoch >= 1),
  from_principal_id      TEXT NOT NULL REFERENCES principals(principal_id),
  to_principal_id        TEXT NOT NULL REFERENCES principals(principal_id),
  delegated_scope_sha256 TEXT NOT NULL,
  run_id                 TEXT REFERENCES runs(run_id) ON DELETE SET NULL,
  external_async_id      TEXT,
  deadline_at            INTEGER NOT NULL,
  status                 TEXT NOT NULL CHECK (status IN ('dispatched','completed','timed_out','abstained','failed','fenced_stale_epoch')),
  cost_micro_usd         INTEGER NOT NULL DEFAULT 0 CHECK (cost_micro_usd >= 0),
  PRIMARY KEY (chain_id, hop_no, to_principal_id)
);

CREATE TABLE review_verdicts (
  verdict_id             TEXT PRIMARY KEY,
  chain_id               TEXT NOT NULL,
  round_no               INTEGER NOT NULL CHECK (round_no >= 1),
  reviewed_target_sha256 TEXT NOT NULL,
  reviewer_principal_id  TEXT NOT NULL REFERENCES principals(principal_id),
  model_family           TEXT NOT NULL,
  saw_other_verdicts     INTEGER NOT NULL DEFAULT 0 CHECK (saw_other_verdicts IN (0,1)),
  verdict                TEXT NOT NULL CHECK (verdict IN ('approve','request_changes','abstain')),
  p0_finding_count       INTEGER NOT NULL DEFAULT 0 CHECK (p0_finding_count >= 0),
  p1_finding_count       INTEGER NOT NULL DEFAULT 0 CHECK (p1_finding_count >= 0),
  artifact_id_ref        TEXT,
  created_at             INTEGER NOT NULL,
  UNIQUE (chain_id, reviewer_principal_id, round_no, reviewed_target_sha256),
  FOREIGN KEY (chain_id, round_no, reviewed_target_sha256)
    REFERENCES collab_rounds(chain_id, round_no, target_sha256) ON DELETE CASCADE,
  CHECK (NOT (verdict = 'approve' AND (p0_finding_count > 0 OR p1_finding_count > 0)))
);

-- verdict_guard_ins/upd generated below by SSOTIr (#212).

-- 6. 確定イベントログ（compaction_verify 追加）＆ OTLP互換 run_spans（sampling_json 追加）
CREATE TABLE events (
  event_id            INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id          TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  run_id              TEXT REFERENCES runs(run_id) ON DELETE SET NULL,
  origin_event_id     INTEGER,
  turn_seq            INTEGER NOT NULL DEFAULT 0,
  kind                TEXT NOT NULL CHECK (kind IN ('user_msg','assistant_msg','tool_call','tool_result','compaction','compaction_verify','approval_req','approval_res','artifact_ready','route_decision','human_takeover','system_notice','cancelled','error')),
  endpoint_id         TEXT,
  parts_json          TEXT NOT NULL,
  text_content        TEXT NOT NULL DEFAULT '',
  taint_class         TEXT NOT NULL DEFAULT 'none' CHECK (taint_class IN ('none','repo_pinned','external')),
  created_at          INTEGER NOT NULL,
  UNIQUE (session_id, event_id)
);
CREATE INDEX idx_events_session ON events(session_id, event_id);

-- (#38) Taint-IFC auto-join: untrusted/tainted events monotonically escalate bound run taint_class
CREATE TRIGGER events_taint_propagate_run
AFTER INSERT ON events
WHEN NEW.run_id IS NOT NULL AND NEW.taint_class != 'none'
BEGIN
  UPDATE runs
     SET tainted = 1,
         taint_class = CASE
           WHEN (CASE NEW.taint_class WHEN 'none' THEN 0 WHEN 'repo_pinned' THEN 1 ELSE 2 END)
              > (CASE taint_class WHEN 'none' THEN 0 WHEN 'repo_pinned' THEN 1 ELSE 2 END)
           THEN NEW.taint_class ELSE taint_class END
   WHERE run_id = NEW.run_id;
END;

CREATE VIRTUAL TABLE events_fts USING fts5(
  text_content, content='events', content_rowid='event_id', tokenize='trigram'
);
CREATE TRIGGER events_ai AFTER INSERT ON events BEGIN
  INSERT INTO events_fts(rowid, text_content) VALUES (new.event_id, new.text_content);
END;
CREATE TRIGGER events_ad AFTER DELETE ON events BEGIN
  INSERT INTO events_fts(events_fts, rowid, text_content) VALUES ('delete', old.event_id, old.text_content);
  UPDATE topic_share_items
     SET excerpt_text = '[deleted_by_author]', artifact_id = NULL, scrubbed_tombstone = 1
   WHERE source_event_id = old.event_id;
END;
CREATE TRIGGER events_au AFTER UPDATE ON events BEGIN
  INSERT INTO events_fts(events_fts, rowid, text_content) VALUES ('delete', old.event_id, old.text_content);
  INSERT INTO events_fts(rowid, text_content) VALUES (new.event_id, new.text_content);
  UPDATE topic_spans SET stale = 1 WHERE session_id = new.session_id AND event_id = new.event_id;
END;

CREATE TABLE run_spans (
  span_id          TEXT PRIMARY KEY,
  run_id           TEXT REFERENCES runs(run_id) ON DELETE SET NULL,
  run_id_audit     TEXT NOT NULL,
  parent_span_id   TEXT,
  kind             TEXT NOT NULL CHECK (kind IN ('step','model_call','tool_call','peer_dispatch','approval_wait','compaction','route_decision','effect_dispatch')),
  endpoint_id      TEXT,
  connector_id     TEXT,
  packet_sha256    TEXT,
  sampling_json    TEXT,
  tool_name        TEXT,
  event_id_ref     INTEGER,
  tokens_in        INTEGER NOT NULL DEFAULT 0,
  tokens_out       INTEGER NOT NULL DEFAULT 0,
  micro_usd        INTEGER NOT NULL DEFAULT 0,
  tainted          INTEGER NOT NULL DEFAULT 0,
  status           TEXT NOT NULL,
  error_class      TEXT,
  started_at       INTEGER NOT NULL,
  ended_at         INTEGER
);
CREATE INDEX idx_spans_run ON run_spans(run_id_audit, started_at);

-- 7. Artifact ＆ プロジェクト境界保証付きトピック抜粋共有（Astra P0-3 完全修正）
CREATE TABLE artifacts (
  artifact_id         TEXT PRIMARY KEY,
  project_id          TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  origin_run_id       TEXT,
  kind                TEXT NOT NULL CHECK (kind IN ('file','image','audio','video','table','diff','screenshot','tool_overflow')),
  filename            TEXT NOT NULL,
  mime_type           TEXT NOT NULL,
  byte_size           INTEGER NOT NULL,
  sha256              TEXT NOT NULL,
  duration_ms         INTEGER,
  storage_rel_path    TEXT NOT NULL,
  provenance_json     TEXT NOT NULL DEFAULT '{}',
  upload_state        TEXT NOT NULL CHECK (upload_state IN ('pending','ready','deleted')),
  expires_at          INTEGER,
  created_at          INTEGER NOT NULL,
  UNIQUE (artifact_id, project_id)
);

CREATE TABLE session_artifact_refs (
  session_id          TEXT NOT NULL,
  project_id          TEXT NOT NULL,
  artifact_id         TEXT NOT NULL,
  first_event_id      INTEGER NOT NULL,
  created_at          INTEGER NOT NULL,
  PRIMARY KEY (session_id, artifact_id),
  FOREIGN KEY (session_id, project_id) REFERENCES sessions(id, project_id) ON DELETE CASCADE,
  FOREIGN KEY (artifact_id, project_id) REFERENCES artifacts(artifact_id, project_id) ON DELETE CASCADE,
  FOREIGN KEY (session_id, first_event_id) REFERENCES events(session_id, event_id) ON DELETE CASCADE
);

CREATE TABLE topics (
  topic_id            TEXT PRIMARY KEY,
  session_id          TEXT NOT NULL,
  project_id          TEXT NOT NULL,
  title               TEXT NOT NULL,
  classifier_source   TEXT NOT NULL DEFAULT 'local_auto' CHECK (classifier_source IN ('local_auto','manual')),
  updated_at          INTEGER NOT NULL,
  UNIQUE (topic_id, project_id),
  FOREIGN KEY (session_id, project_id) REFERENCES sessions(id, project_id) ON DELETE CASCADE
);

CREATE TABLE topic_spans (
  span_id             TEXT PRIMARY KEY,
  topic_id            TEXT NOT NULL REFERENCES topics(topic_id) ON DELETE CASCADE,
  session_id          TEXT NOT NULL,
  event_id            INTEGER NOT NULL,
  char_start          INTEGER NOT NULL,
  char_end            INTEGER NOT NULL,
  artifact_id         TEXT,
  stale               INTEGER NOT NULL DEFAULT 0 CHECK (stale IN (0,1)),
  FOREIGN KEY (session_id, event_id) REFERENCES events(session_id, event_id) ON DELETE CASCADE
);

CREATE TABLE topic_shares (
  share_id            TEXT PRIMARY KEY,
  project_id          TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  source_session_id   TEXT NOT NULL,
  source_topic_id     TEXT,
  target_session_id   TEXT NOT NULL,
  shared_by           TEXT NOT NULL REFERENCES principals(principal_id),
  share_mode          TEXT NOT NULL DEFAULT 'snapshot_frozen' CHECK (share_mode IN ('snapshot_frozen')),
  frozen_max_event_id INTEGER NOT NULL,
  created_at          INTEGER NOT NULL,
  UNIQUE (share_id, project_id),
  FOREIGN KEY (source_session_id, project_id) REFERENCES sessions(id, project_id) ON DELETE CASCADE,
  FOREIGN KEY (target_session_id, project_id) REFERENCES sessions(id, project_id) ON DELETE CASCADE,
  FOREIGN KEY (source_topic_id, project_id) REFERENCES topics(topic_id, project_id) ON DELETE NO ACTION
);

CREATE TABLE topic_share_items (
  item_id             INTEGER PRIMARY KEY AUTOINCREMENT,
  share_id            TEXT NOT NULL,
  project_id          TEXT NOT NULL,
  source_event_id     INTEGER NOT NULL,
  excerpt_text        TEXT NOT NULL,
  artifact_id         TEXT,
  scrubbed_tombstone  INTEGER NOT NULL DEFAULT 0 CHECK (scrubbed_tombstone IN (0,1)),
  FOREIGN KEY (share_id, project_id) REFERENCES topic_shares(share_id, project_id) ON DELETE CASCADE,
  FOREIGN KEY (artifact_id, project_id) REFERENCES artifacts(artifact_id, project_id) ON DELETE NO ACTION
);

-- Astra ②: 元トピック単体削除時・添付削除時に project_id (NOT NULL) を壊さず参照列のみ NULL 化
CREATE TRIGGER topic_bd_detach_shares
BEFORE DELETE ON topics
BEGIN
  UPDATE topic_shares SET source_topic_id = NULL
   WHERE project_id = OLD.project_id AND source_topic_id = OLD.topic_id;
END;

CREATE TRIGGER artifact_bd_detach_share_items
BEFORE DELETE ON artifacts
BEGIN
  UPDATE topic_share_items SET artifact_id = NULL
   WHERE project_id = OLD.project_id AND artifact_id = OLD.artifact_id;
END;

CREATE VIRTUAL TABLE topic_share_items_fts USING fts5(
  excerpt_text, content='topic_share_items', content_rowid='item_id', tokenize='trigram'
);
CREATE TRIGGER topic_share_items_ai AFTER INSERT ON topic_share_items BEGIN
  INSERT INTO topic_share_items_fts(rowid, excerpt_text) VALUES (new.item_id, new.excerpt_text);
END;
CREATE TRIGGER topic_share_items_ad AFTER DELETE ON topic_share_items BEGIN
  INSERT INTO topic_share_items_fts(topic_share_items_fts, rowid, excerpt_text) VALUES ('delete', old.item_id, old.excerpt_text);
END;
CREATE TRIGGER topic_share_items_au AFTER UPDATE ON topic_share_items BEGIN
  INSERT INTO topic_share_items_fts(topic_share_items_fts, rowid, excerpt_text) VALUES ('delete', old.item_id, old.excerpt_text);
  INSERT INTO topic_share_items_fts(rowid, excerpt_text) VALUES (new.item_id, new.excerpt_text);
END;

-- 8. チャネル4表 ＆ Outbox（H2 & H4 & Astra P1 #1：project_id・peer_dispatch 2軸Egress強制・降格/同意撤回時の自動取消）
CREATE TABLE channel_installations (
  channel_id            TEXT PRIMARY KEY,
  channel_type          TEXT NOT NULL,
  verify_mode           TEXT NOT NULL,
  secret_keychain_ref   TEXT NOT NULL,
  outbound_callback_url TEXT,
  default_profile_id    TEXT NOT NULL,
  project_id            TEXT REFERENCES projects(id) ON DELETE CASCADE,
  created_at            INTEGER NOT NULL
);

CREATE TABLE channel_conversations (
  channel_id          TEXT NOT NULL REFERENCES channel_installations(channel_id) ON DELETE CASCADE,
  external_thread_id  TEXT NOT NULL,
  session_id          TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  reply_target_json   TEXT NOT NULL,
  PRIMARY KEY (channel_id, external_thread_id)
);

CREATE TABLE channel_principals (
  channel_id          TEXT NOT NULL REFERENCES channel_installations(channel_id) ON DELETE CASCADE,
  external_sender_id  TEXT NOT NULL,
  principal_id        TEXT NOT NULL REFERENCES principals(principal_id),
  role                TEXT NOT NULL,
  PRIMARY KEY (channel_id, external_sender_id)
);

CREATE TABLE channel_deliveries (
  channel_id          TEXT NOT NULL REFERENCES channel_installations(channel_id) ON DELETE CASCADE,
  external_event_id   TEXT NOT NULL,
  run_id              TEXT REFERENCES runs(run_id) ON DELETE SET NULL,
  run_id_audit        TEXT NOT NULL,
  payload_sha256      TEXT NOT NULL,
  received_at         INTEGER NOT NULL,
  PRIMARY KEY (channel_id, external_event_id)
);

CREATE TABLE external_effects (
  effect_id               TEXT PRIMARY KEY,
  project_id              TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  run_id                  TEXT REFERENCES runs(run_id) ON DELETE SET NULL,
  run_id_audit            TEXT NOT NULL,
  session_id_audit        TEXT NOT NULL,
  connector_id            TEXT,
  target_kind             TEXT NOT NULL CHECK (target_kind IN ('channel_reply','channel_forward','voice_send','scm_issue','scm_push','scm_pr','scm_merge','scm_release','peer_dispatch','connector_write','webhook_send')),
  target_ref              TEXT NOT NULL,
  effect_idempotency_key  TEXT NOT NULL UNIQUE,
  canonical_req_sha256    TEXT NOT NULL,
  durable_payload_json    TEXT,
  lease_owner             TEXT,
  lease_expires_at        INTEGER,
  external_receipt_id     TEXT,
  approval_id             TEXT,
  status                  TEXT NOT NULL CHECK (status IN ('prepared','canceled_before_dispatch','dispatched_unknown','confirmed','failed','reconcile_required')),
  updated_at              INTEGER NOT NULL
);
CREATE INDEX idx_effect_reservation ON external_effects(external_receipt_id) WHERE external_receipt_id GLOB 'res:*';
-- (#138) Partial index for usage_ledger_joint_invariant_guard: O(log E) lookup instead of O(E) full scan.
CREATE INDEX idx_external_effects_receipt_joint_guard
  ON external_effects(external_receipt_id)
  WHERE status IN ('confirmed', 'reconcile_required');

-- external_effects_consume_approval, project_egress_downgrade_evicts_external & consent_revocation_cancels_prepared_peer_dispatch emitted below in BEGIN LEAN-GENERATED SSOT TRIGGERS (#174)

CREATE TABLE effect_artifact_holds (
  effect_id           TEXT NOT NULL REFERENCES external_effects(effect_id) ON DELETE CASCADE,
  artifact_id         TEXT NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
  hold_expires_at     INTEGER NOT NULL,
  PRIMARY KEY (effect_id, artifact_id)
);

-- 9. コネクター・プラン枠台帳（H16）・MCP説明ピン・記憶＆スキル検疫（H11）・プラグイン・自動化（params_sha256冪等）
CREATE TABLE connectors (
  connector_id        TEXT PRIMARY KEY,
  provider            TEXT NOT NULL,
  owner_principal_id  TEXT NOT NULL REFERENCES principals(principal_id),
  project_id          TEXT REFERENCES projects(id) ON DELETE CASCADE,
  account_label       TEXT NOT NULL,
  scopes_json         TEXT NOT NULL,
  secret_keychain_ref TEXT NOT NULL,
  status              TEXT NOT NULL CHECK (status IN ('pending_auth','active','token_expired','revoked')),
  updated_at          INTEGER NOT NULL
);

CREATE TABLE plan_quota_windows (
  connector_id      TEXT NOT NULL REFERENCES peer_connectors(connector_id) ON DELETE CASCADE,
  window_kind       TEXT NOT NULL CHECK (window_kind IN ('rolling_5h','weekly','monthly','monthly_api_credit')),
  used_bps          INTEGER NOT NULL CHECK (used_bps BETWEEN 0 AND 10000),
  resets_at         INTEGER,
  observed_at       INTEGER NOT NULL,
  source            TEXT NOT NULL CHECK (source IN ('vendor_header','vendor_usage_api','manual')),
  PRIMARY KEY (connector_id, window_kind)
);

-- J7: MIOU型「起動即実行マルウェア」を防ぐ stdio MCP サーバー本体の出所・SHA-256 固定台帳
CREATE TABLE mcp_servers (
  server_id        TEXT PRIMARY KEY,
  transport        TEXT NOT NULL CHECK (transport IN ('stdio','streamable_http')),
  launch_cmd_json  TEXT NOT NULL,
  source_kind      TEXT NOT NULL CHECK (source_kind IN ('official_registry','vendor_signed','owner_built','other')),
  source_ref       TEXT NOT NULL,
  artifact_sha256  TEXT,
  approved_by      TEXT NOT NULL REFERENCES principals(principal_id),
  status           TEXT NOT NULL DEFAULT 'quarantined' CHECK (status IN ('quarantined','enabled','incompatible_isolated')),
  approved_at      INTEGER NOT NULL,
  CHECK (transport != 'stdio' OR artifact_sha256 IS NOT NULL)
);

CREATE TABLE mcp_tool_pins (
  server_id         TEXT NOT NULL,
  tool_name         TEXT NOT NULL,
  descriptor_sha256 TEXT NOT NULL,
  side_effect_class TEXT NOT NULL DEFAULT 'write_external' CHECK (side_effect_class IN ('read','write_local','write_external','destructive')),
  approved_at       INTEGER NOT NULL,
  PRIMARY KEY (server_id, tool_name)
);

CREATE TABLE memory_quarantine (
  id                   TEXT PRIMARY KEY,
  scope_path           TEXT NOT NULL,
  content              TEXT NOT NULL,
  source_run_id_audit  TEXT NOT NULL,
  source_event_id      INTEGER,
  taint_source_summary TEXT NOT NULL,
  created_at           INTEGER NOT NULL,
  status               TEXT NOT NULL CHECK (status IN ('pending','applied','rejected'))
);

CREATE TABLE skill_quarantine (
  skill_id             TEXT PRIMARY KEY,
  source_uri           TEXT NOT NULL,
  tree_sha256          TEXT NOT NULL,
  static_scan_findings TEXT NOT NULL,
  status               TEXT NOT NULL CHECK (status IN ('pending','approved','rejected')),
  reviewed_by          TEXT REFERENCES principals(principal_id),
  created_at           INTEGER NOT NULL
);

CREATE TABLE plugins (
  plugin_id           TEXT NOT NULL,
  version             TEXT NOT NULL,
  manifest_json       TEXT NOT NULL,
  schema_json         TEXT NOT NULL,
  sha256_digest       TEXT NOT NULL,
  status              TEXT NOT NULL CHECK (status IN ('installed','enabled','disabled','incompatible_isolated')),
  installed_at        INTEGER NOT NULL,
  PRIMARY KEY (plugin_id, version)
);

CREATE TABLE automations (
  automation_id                 TEXT PRIMARY KEY,
  project_id                    TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  profile_id                    TEXT NOT NULL DEFAULT 'github-factory',
  trigger_kind                  TEXT NOT NULL CHECK (trigger_kind IN ('cron','oneshot','github_event','inbound_mcp_schedule')),
  cron_expr                     TEXT,
  run_at_unix                   INTEGER,
  event_filter_json             TEXT,
  timezone_iana                 TEXT NOT NULL DEFAULT 'UTC',
  misfire_policy                TEXT NOT NULL DEFAULT 'fire_once_within_window',
  misfire_window_sec            INTEGER NOT NULL DEFAULT 3600,
  session_mode                  TEXT NOT NULL DEFAULT 'new_session',
  use_worktree                  INTEGER NOT NULL DEFAULT 1,
  max_concurrent_runs           INTEGER NOT NULL DEFAULT 1,
  max_budget_per_fire_micro_usd INTEGER NOT NULL DEFAULT 1000000,
  max_gpu_ms_per_fire           INTEGER,
  prompt_template               TEXT NOT NULL,
  enabled                       INTEGER NOT NULL DEFAULT 1,
  last_run_at                   INTEGER,
  next_run_at                   INTEGER
);

CREATE TABLE automation_fires (
  automation_id       TEXT NOT NULL REFERENCES automations(automation_id) ON DELETE CASCADE,
  fire_slot_key       TEXT NOT NULL,
  params_sha256       TEXT NOT NULL,
  run_id              TEXT REFERENCES runs(run_id) ON DELETE SET NULL,
  run_id_audit        TEXT NOT NULL,
  fired_at            INTEGER NOT NULL,
  PRIMARY KEY (automation_id, fire_slot_key)
);

-- 10. 事前承認マージ方針（H7: owner降格時即時失効）・マージキュー（H19）・承認（Astra P0-1 & H9 完全修正）
CREATE TABLE merge_policies (
  policy_id                   TEXT PRIMARY KEY,
  project_id                  TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  path_globs_json             TEXT NOT NULL,
  touches_trust_core          INTEGER NOT NULL DEFAULT 0 CHECK (touches_trust_core = 0),
  max_diff_lines              INTEGER NOT NULL DEFAULT 300 CHECK (max_diff_lines > 0),
  allowed_actions             TEXT NOT NULL DEFAULT 'merge_only' CHECK (allowed_actions IN ('merge_only','merge_and_release')),
  required_gates_version      TEXT NOT NULL,
  min_distinct_model_families INTEGER NOT NULL DEFAULT 2 CHECK (min_distinct_model_families >= 2),
  approved_by_principal       TEXT NOT NULL REFERENCES principals(principal_id),
  revoked                     INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0,1)),
  created_at                  INTEGER NOT NULL,
  expires_at                  INTEGER NOT NULL CHECK (expires_at > created_at AND expires_at - created_at <= 2592000)
);

-- merge_policy_owner_only_ins / _upd & owner_change_revokes_merge_policies emitted below in BEGIN LEAN-GENERATED SSOT TRIGGERS (#171)

CREATE TABLE merge_queue (
  project_id   TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  target_ref   TEXT NOT NULL,
  position     INTEGER NOT NULL CHECK (position >= 1),
  pr_ref       TEXT NOT NULL,
  head_sha     TEXT NOT NULL,
  status       TEXT NOT NULL CHECK (status IN ('queued','verifying','merged','aborted')),
  enqueued_at  INTEGER NOT NULL,
  PRIMARY KEY (project_id, target_ref, position)
);
CREATE UNIQUE INDEX merge_queue_one_live_entry
ON merge_queue(project_id, pr_ref) WHERE status IN ('queued','verifying');

-- WebAuthn / 端末鍵署名デバイス台帳（人間専用・画面なしウェアラブルの visual_diff 詐称禁止［J13］）と音声プレイブック（J10）
CREATE TABLE paired_devices (
  device_id           TEXT PRIMARY KEY,
  principal_id        TEXT NOT NULL REFERENCES principals(principal_id),
  device_kind         TEXT NOT NULL CHECK (device_kind IN ('biometric_wearable','smartphone_pwa','desktop_cli','web_browser')),
  device_label        TEXT NOT NULL,
  public_key_pem      TEXT NOT NULL,
  biometric_capable   INTEGER NOT NULL DEFAULT 0 CHECK (biometric_capable IN (0,1)),
  visual_diff_capable INTEGER NOT NULL DEFAULT 0 CHECK (visual_diff_capable IN (0,1)),
  last_sign_count     INTEGER NOT NULL DEFAULT 0 CHECK (last_sign_count >= 0),
  status              TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked')),
  paired_at           INTEGER NOT NULL,
  revoked_at          INTEGER
);

-- paired_device_guard_ins / _upd emitted below in BEGIN LEAN-GENERATED SSOT TRIGGERS (#171)

CREATE TABLE owner_playbooks (
  playbook_id          TEXT PRIMARY KEY,
  project_id           TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  owner_principal_id   TEXT NOT NULL REFERENCES principals(principal_id),
  trigger_phrase       TEXT NOT NULL,
  action_template_json TEXT NOT NULL,
  max_risk_score_bps   INTEGER NOT NULL DEFAULT 7499 CHECK (max_risk_score_bps BETWEEN 0 AND 8999),
  require_biometric    INTEGER NOT NULL DEFAULT 1 CHECK (require_biometric IN (0,1)),
  enabled              INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0,1)),
  created_at           INTEGER NOT NULL
);

-- owner_playbook_guard_ins / _upd emitted below in BEGIN LEAN-GENERATED SSOT TRIGGERS (#171)

-- Astra ① & J2: 操作・対象・読上げ要約に拘束された 1回限りチャレンジ台帳（リプレイ攻撃を単一Tx消費で物理遮断）
CREATE TABLE approval_challenges (
  challenge_id            TEXT PRIMARY KEY,
  target_approval_id      TEXT NOT NULL,
  project_id              TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  device_id               TEXT NOT NULL REFERENCES paired_devices(device_id) ON DELETE CASCADE,
  action_scope            TEXT NOT NULL,
  target_resource         TEXT NOT NULL,
  canonical_args_hash     TEXT NOT NULL,
  summary_sha256          TEXT NOT NULL,
  issued_at               INTEGER NOT NULL,
  expires_at              INTEGER NOT NULL CHECK (expires_at > issued_at),
  consumed_by_approval_id TEXT UNIQUE
);

CREATE TABLE approvals (
  approval_id            TEXT PRIMARY KEY,
  project_id             TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  run_id                 TEXT REFERENCES runs(run_id) ON DELETE SET NULL,
  run_id_audit           TEXT NOT NULL,
  event_id               INTEGER REFERENCES events(event_id) ON DELETE SET NULL,
  requested_by_principal TEXT NOT NULL REFERENCES principals(principal_id),
  required_role          TEXT NOT NULL DEFAULT 'owner' CHECK (required_role IN ('owner','admin','member')),
  action_scope           TEXT NOT NULL DEFAULT 'tool_call' CHECK (action_scope IN ('tool_call','channel_forward','peer_egress','scm_issue','scm_push','scm_pr','scm_merge','scm_release','trust_core_override','memory_quarantine')),
  decision_mode          TEXT NOT NULL DEFAULT 'interactive' CHECK (decision_mode IN ('interactive','delegated_policy')),
  merge_policy_id        TEXT REFERENCES merge_policies(policy_id),
  connector_id           TEXT,
  tool_name              TEXT NOT NULL,
  side_effect_class      TEXT NOT NULL CHECK (side_effect_class IN ('read','write_local','write_external','destructive')),
  taint_source_summary   TEXT,
  target_resource        TEXT NOT NULL,
  canonical_args_hash    TEXT NOT NULL,
  command_preview        TEXT NOT NULL,
  summary_sha256         TEXT NOT NULL,
  risk_score_bps         INTEGER NOT NULL CHECK (risk_score_bps BETWEEN 0 AND 10000),
  idle_expires_at        INTEGER NOT NULL,
  hard_expires_at        INTEGER NOT NULL CHECK (hard_expires_at >= idle_expires_at),
  status                 TEXT NOT NULL CHECK (status IN ('pending','approved','rejected','expired')),
  approved_via_device_id TEXT REFERENCES paired_devices(device_id),
  challenge_id           TEXT UNIQUE REFERENCES approval_challenges(challenge_id),
  assurance_proof_sha256 TEXT,
  auth_assurance         TEXT CHECK (auth_assurance IN ('session_token','device_key','hardware_biometric','hardware_biometric_visual_diff','delegated_policy')),
  decided_by_principal   TEXT REFERENCES principals(principal_id),
  decided_at             INTEGER,
  consumed_by_effect_id  TEXT UNIQUE,
  UNIQUE (approval_id, project_id),
  CHECK (side_effect_class != 'destructive' OR risk_score_bps >= 7500),
  CHECK (action_scope NOT IN ('scm_merge','scm_release') OR risk_score_bps >= 7500),
  CHECK (action_scope != 'trust_core_override' OR risk_score_bps >= 9500),
  CHECK (NOT (action_scope = 'trust_core_override' AND merge_policy_id IS NOT NULL)),
  CHECK ((decision_mode = 'interactive' AND merge_policy_id IS NULL) OR (decision_mode = 'delegated_policy' AND merge_policy_id IS NOT NULL)),
  CHECK (status NOT IN ('approved','rejected') OR (decided_at IS NOT NULL AND decided_at <= idle_expires_at AND decided_at <= hard_expires_at)),
  CHECK (decided_by_principal IS NULL OR decided_at IS NOT NULL)
);

-- approvals_human_role_guard_ins / _upd emitted below in BEGIN LEAN-GENERATED SSOT TRIGGERS (#167)

-- Merge approval consumption generated from SSOTIr (#210).

-- 11. リリース系譜台帳（Astra P0-2 & H8 & Astra P1 #3：同一project複合FK・scm_release照合・5ターゲット個別資産＆再開ステージ）
CREATE TABLE release_ledgers (
  release_id                 TEXT PRIMARY KEY,
  project_id                 TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  semver_tag                 TEXT NOT NULL,
  issue_ref                  TEXT NOT NULL,
  task_spec_sha256           TEXT NOT NULL,
  chain_id                   TEXT REFERENCES collab_chains(chain_id) ON DELETE SET NULL,
  gates_manifest_version     TEXT NOT NULL,
  gate_receipts_json         TEXT NOT NULL CHECK (length(gate_receipts_json) > 10),
  pr_verified_commit_sha     TEXT NOT NULL,
  merge_commit_sha           TEXT NOT NULL,
  tag_target_commit_sha      TEXT NOT NULL,
  tree_sha256                TEXT NOT NULL,
  factory_tool_versions_json TEXT NOT NULL CHECK (length(factory_tool_versions_json) > 2),
  assets_sha256_json         TEXT NOT NULL,
  approval_id                TEXT NOT NULL,
  release_stage              TEXT NOT NULL DEFAULT 'merged' CHECK (release_stage IN ('merged','tagged','assets_uploading','smoke_verifying','published','yanked')),
  post_release_smoke_status  TEXT NOT NULL DEFAULT 'pending' CHECK (post_release_smoke_status IN ('pending','passed','failed','yanked')),
  post_release_smoke_at      INTEGER,
  superseded_by_semver       TEXT,
  published_at               INTEGER,
  UNIQUE (project_id, semver_tag),
  FOREIGN KEY (approval_id, project_id) REFERENCES approvals(approval_id, project_id),
  CHECK (tag_target_commit_sha = merge_commit_sha),
  CHECK (release_stage != 'published' OR (post_release_smoke_status = 'passed' AND published_at IS NOT NULL))
);

CREATE TABLE release_asset_receipts (
  release_id       TEXT NOT NULL REFERENCES release_ledgers(release_id) ON DELETE CASCADE,
  target_platform  TEXT NOT NULL CHECK (target_platform IN ('darwin/arm64','windows/arm64','windows/amd64','linux/arm64','linux/amd64')),
  asset_sha256     TEXT NOT NULL,
  byte_size        INTEGER NOT NULL CHECK (byte_size > 0 AND byte_size <= 31457280),
  upload_status    TEXT NOT NULL CHECK (upload_status IN ('uploaded','smoke_verified','hash_mismatch')),
  verified_at      INTEGER,
  PRIMARY KEY (release_id, target_platform)
);

-- Release lineage and receipt guards are generated together below (#199).

CREATE TABLE release_rechecks (
  recheck_id      TEXT PRIMARY KEY,
  release_id      TEXT NOT NULL REFERENCES release_ledgers(release_id) ON DELETE CASCADE,
  target_platform TEXT NOT NULL CHECK (target_platform IN ('darwin/arm64','windows/arm64','windows/amd64','linux/arm64','linux/amd64')),
  observed_sha256 TEXT NOT NULL,
  check_status    TEXT NOT NULL CHECK (check_status IN ('passed','hash_mismatch','download_failed')),
  checked_at      INTEGER NOT NULL
);

CREATE TABLE defect_gate_ledger (
  defect_id                       TEXT PRIMARY KEY,
  project_id                      TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  discovered_by_kind              TEXT NOT NULL CHECK (discovered_by_kind IN ('cross_family_peer','surprise_qa','planted_fault','human_review','post_release_smoke')),
  missed_by_model_family          TEXT,
  caught_by_model_family          TEXT,
  distilled_kind                  TEXT NOT NULL CHECK (distilled_kind IN ('lean_theorem','sqlite_constraint','ci_gate_test')),
  distilled_artifact_path         TEXT NOT NULL,
  verified_non_recurring_releases INTEGER NOT NULL DEFAULT 0,
  created_at                      INTEGER NOT NULL
);

CREATE TABLE usage_ledger (
  reservation_id      TEXT PRIMARY KEY,
  run_id              TEXT REFERENCES runs(run_id) ON DELETE SET NULL,
  chain_id            TEXT REFERENCES collab_chains(chain_id) ON DELETE SET NULL,
  run_id_audit        TEXT NOT NULL,
  project_id          TEXT,
  principal_id        TEXT,
  automation_id       TEXT,
  accounting_day_utc  TEXT NOT NULL,
  pricing_version     TEXT NOT NULL,
  endpoint_id         TEXT NOT NULL,
  model               TEXT NOT NULL,
  unit_kind           TEXT NOT NULL DEFAULT 'tokens' CHECK (unit_kind IN ('tokens','audio_sec','image_count','video_sec','fixed_call','gpu_ms')),
  input_units         INTEGER NOT NULL DEFAULT 0,
  output_units        INTEGER NOT NULL DEFAULT 0,
  reserved_micro_usd  INTEGER NOT NULL DEFAULT 0,
  settled_micro_usd   INTEGER NOT NULL DEFAULT 0,
  state               TEXT NOT NULL CHECK (state IN ('reserved','settled','settled_uncancelable_unknown','refunded')),
  latency_ms          INTEGER NOT NULL DEFAULT 0,
  created_at          INTEGER NOT NULL
);
CREATE INDEX idx_usage_day ON usage_ledger(accounting_day_utc, state);
CREATE INDEX idx_usage_principal_day ON usage_ledger(principal_id, accounting_day_utc);
CREATE INDEX idx_usage_automation_day ON usage_ledger(automation_id, accounting_day_utc);
CREATE INDEX idx_usage_chain ON usage_ledger(chain_id);

CREATE TABLE snapshot_locks (lock_id TEXT PRIMARY KEY, created_at INTEGER NOT NULL);
CREATE TABLE push_subscriptions (
  id TEXT PRIMARY KEY, principal_id TEXT NOT NULL REFERENCES principals(principal_id), endpoint TEXT NOT NULL UNIQUE,
  p256dh_key TEXT NOT NULL, auth_key TEXT NOT NULL, created_at INTEGER NOT NULL
);

-- (#40) Persistent HTTP Idempotency-Key (IETF draft-09) ledger for mutating /api/v1/* endpoints
CREATE TABLE api_idempotency (
  principal_id       TEXT NOT NULL,
  idem_key           TEXT NOT NULL,
  method             TEXT NOT NULL,
  route              TEXT NOT NULL,
  fingerprint_sha256 TEXT NOT NULL,
  state              TEXT NOT NULL CHECK (state IN ('in_progress','completed')),
  status_code        INTEGER NOT NULL DEFAULT 0,
  response_json      TEXT NOT NULL DEFAULT '',
  created_at         INTEGER NOT NULL,
  expires_at         INTEGER NOT NULL,
  PRIMARY KEY (principal_id, idem_key, method, route)
);

-- BEGIN LEAN-GENERATED SSOT TRIGGERS (DO NOT EDIT; generated by `lake exe leanrein-gen --emit-sql-triggers`)
CREATE TRIGGER runs_status_fsm_guard
BEFORE UPDATE OF status ON runs
WHEN OLD.status != NEW.status
  AND NOT (
      (OLD.status = 'queued' AND NEW.status = 'running')
    OR
      (OLD.status = 'queued' AND NEW.status = 'waiting_approval')
    OR
      (OLD.status = 'queued' AND NEW.status = 'waiting_human_browser')
    OR
      (OLD.status = 'queued' AND NEW.status = 'reconcile_required')
    OR
      (OLD.status = 'queued' AND NEW.status = 'completed')
    OR
      (OLD.status = 'queued' AND NEW.status = 'cancelled')
    OR
      (OLD.status = 'queued' AND NEW.status = 'failed')
    OR
      (OLD.status = 'running' AND NEW.status = 'waiting_approval')
    OR
      (OLD.status = 'running' AND NEW.status = 'waiting_human_browser')
    OR
      (OLD.status = 'running' AND NEW.status = 'reconcile_required')
    OR
      (OLD.status = 'running' AND NEW.status = 'completed')
    OR
      (OLD.status = 'running' AND NEW.status = 'cancelled')
    OR
      (OLD.status = 'running' AND NEW.status = 'failed')
    OR
      (OLD.status = 'waiting_approval' AND NEW.status = 'running')
    OR
      (OLD.status = 'waiting_approval' AND NEW.status = 'waiting_human_browser')
    OR
      (OLD.status = 'waiting_approval' AND NEW.status = 'reconcile_required')
    OR
      (OLD.status = 'waiting_approval' AND NEW.status = 'completed')
    OR
      (OLD.status = 'waiting_approval' AND NEW.status = 'cancelled')
    OR
      (OLD.status = 'waiting_approval' AND NEW.status = 'failed')
    OR
      (OLD.status = 'waiting_human_browser' AND NEW.status = 'running')
    OR
      (OLD.status = 'waiting_human_browser' AND NEW.status = 'waiting_approval')
    OR
      (OLD.status = 'waiting_human_browser' AND NEW.status = 'reconcile_required')
    OR
      (OLD.status = 'waiting_human_browser' AND NEW.status = 'completed')
    OR
      (OLD.status = 'waiting_human_browser' AND NEW.status = 'cancelled')
    OR
      (OLD.status = 'waiting_human_browser' AND NEW.status = 'failed')
    OR
      (OLD.status = 'reconcile_required' AND NEW.status = 'cancelled')
  )
BEGIN
  SELECT RAISE(ABORT, 'runs.status illegal FSM transition');
END;

CREATE TRIGGER approvals_status_fsm_guard
BEFORE UPDATE OF status ON approvals
WHEN OLD.status != NEW.status
  AND NOT (
      (OLD.status = 'pending' AND NEW.status = 'approved')
    OR
      (OLD.status = 'pending' AND NEW.status = 'rejected')
    OR
      (OLD.status = 'pending' AND NEW.status = 'expired')
  )
BEGIN
  SELECT RAISE(ABORT, 'approvals.status illegal FSM transition');
END;

CREATE TRIGGER external_effects_status_fsm_guard
BEFORE UPDATE OF status ON external_effects
WHEN OLD.status != NEW.status
  AND NOT (
      (OLD.status = 'prepared' AND NEW.status = 'canceled_before_dispatch')
    OR
      (OLD.status = 'prepared' AND NEW.status = 'dispatched_unknown')
    OR
      (OLD.status = 'prepared' AND NEW.status = 'confirmed')
    OR
      (OLD.status = 'prepared' AND NEW.status = 'failed')
    OR
      (OLD.status = 'prepared' AND NEW.status = 'reconcile_required')
    OR
      (OLD.status = 'dispatched_unknown' AND NEW.status = 'confirmed')
    OR
      (OLD.status = 'dispatched_unknown' AND NEW.status = 'failed')
    OR
      (OLD.status = 'dispatched_unknown' AND NEW.status = 'reconcile_required')
    OR
      (OLD.status = 'dispatched_unknown' AND NEW.status = 'canceled_before_dispatch')
    OR
      (OLD.status = 'reconcile_required' AND NEW.status = 'confirmed')
    OR
      (OLD.status = 'reconcile_required' AND NEW.status = 'failed')
  )
BEGIN
  SELECT RAISE(ABORT, 'external_effects.status illegal FSM transition');
END;

CREATE TRIGGER usage_ledger_state_fsm_guard
BEFORE UPDATE OF state ON usage_ledger
WHEN OLD.state != NEW.state
  AND NOT (
      (OLD.state = 'reserved' AND NEW.state = 'settled')
    OR
      (OLD.state = 'reserved' AND NEW.state = 'settled_uncancelable_unknown')
    OR
      (OLD.state = 'reserved' AND NEW.state = 'refunded')
  )
BEGIN
  SELECT RAISE(ABORT, 'usage_ledger.state illegal FSM transition');
END;

CREATE TRIGGER release_ledgers_stage_fsm_guard
BEFORE UPDATE OF release_stage ON release_ledgers
WHEN OLD.release_stage != NEW.release_stage
  AND NOT (
      (OLD.release_stage = 'merged' AND NEW.release_stage = 'tagged')
    OR
      (OLD.release_stage = 'merged' AND NEW.release_stage = 'assets_uploading')
    OR
      (OLD.release_stage = 'merged' AND NEW.release_stage = 'smoke_verifying')
    OR
      (OLD.release_stage = 'merged' AND NEW.release_stage = 'published')
    OR
      (OLD.release_stage = 'merged' AND NEW.release_stage = 'yanked')
    OR
      (OLD.release_stage = 'tagged' AND NEW.release_stage = 'assets_uploading')
    OR
      (OLD.release_stage = 'tagged' AND NEW.release_stage = 'smoke_verifying')
    OR
      (OLD.release_stage = 'tagged' AND NEW.release_stage = 'published')
    OR
      (OLD.release_stage = 'tagged' AND NEW.release_stage = 'yanked')
    OR
      (OLD.release_stage = 'assets_uploading' AND NEW.release_stage = 'smoke_verifying')
    OR
      (OLD.release_stage = 'assets_uploading' AND NEW.release_stage = 'published')
    OR
      (OLD.release_stage = 'assets_uploading' AND NEW.release_stage = 'yanked')
    OR
      (OLD.release_stage = 'smoke_verifying' AND NEW.release_stage = 'published')
    OR
      (OLD.release_stage = 'smoke_verifying' AND NEW.release_stage = 'yanked')
    OR
      (OLD.release_stage = 'published' AND NEW.release_stage = 'yanked')
  )
BEGIN
  SELECT RAISE(ABORT, 'release_ledgers.release_stage illegal FSM transition');
END;

CREATE TRIGGER merge_queue_status_fsm_guard
BEFORE UPDATE OF status ON merge_queue
WHEN OLD.status != NEW.status
  AND NOT (
      (OLD.status = 'queued' AND NEW.status = 'verifying')
    OR
      (OLD.status = 'queued' AND NEW.status = 'merged')
    OR
      (OLD.status = 'queued' AND NEW.status = 'aborted')
    OR
      (OLD.status = 'verifying' AND NEW.status = 'merged')
    OR
      (OLD.status = 'verifying' AND NEW.status = 'aborted')
  )
BEGIN
  SELECT RAISE(ABORT, 'merge_queue.status illegal FSM transition');
END;

CREATE TRIGGER collab_chains_stage_fsm_guard
BEFORE UPDATE OF stage ON collab_chains
WHEN OLD.stage != NEW.stage
  AND NOT (
      (OLD.stage = 'scouting' AND NEW.stage = 'drafting')
    OR
      (OLD.stage = 'scouting' AND NEW.stage = 'parallel_review')
    OR
      (OLD.stage = 'scouting' AND NEW.stage = 'synthesizing')
    OR
      (OLD.stage = 'scouting' AND NEW.stage = 'gate_verifying')
    OR
      (OLD.stage = 'scouting' AND NEW.stage = 'waiting_human_checkpoint')
    OR
      (OLD.stage = 'scouting' AND NEW.stage = 'completed')
    OR
      (OLD.stage = 'scouting' AND NEW.stage = 'aborted')
    OR
      (OLD.stage = 'drafting' AND NEW.stage = 'scouting')
    OR
      (OLD.stage = 'drafting' AND NEW.stage = 'parallel_review')
    OR
      (OLD.stage = 'drafting' AND NEW.stage = 'synthesizing')
    OR
      (OLD.stage = 'drafting' AND NEW.stage = 'gate_verifying')
    OR
      (OLD.stage = 'drafting' AND NEW.stage = 'waiting_human_checkpoint')
    OR
      (OLD.stage = 'drafting' AND NEW.stage = 'completed')
    OR
      (OLD.stage = 'drafting' AND NEW.stage = 'aborted')
    OR
      (OLD.stage = 'parallel_review' AND NEW.stage = 'scouting')
    OR
      (OLD.stage = 'parallel_review' AND NEW.stage = 'drafting')
    OR
      (OLD.stage = 'parallel_review' AND NEW.stage = 'synthesizing')
    OR
      (OLD.stage = 'parallel_review' AND NEW.stage = 'gate_verifying')
    OR
      (OLD.stage = 'parallel_review' AND NEW.stage = 'waiting_human_checkpoint')
    OR
      (OLD.stage = 'parallel_review' AND NEW.stage = 'completed')
    OR
      (OLD.stage = 'parallel_review' AND NEW.stage = 'aborted')
    OR
      (OLD.stage = 'synthesizing' AND NEW.stage = 'scouting')
    OR
      (OLD.stage = 'synthesizing' AND NEW.stage = 'drafting')
    OR
      (OLD.stage = 'synthesizing' AND NEW.stage = 'parallel_review')
    OR
      (OLD.stage = 'synthesizing' AND NEW.stage = 'gate_verifying')
    OR
      (OLD.stage = 'synthesizing' AND NEW.stage = 'waiting_human_checkpoint')
    OR
      (OLD.stage = 'synthesizing' AND NEW.stage = 'completed')
    OR
      (OLD.stage = 'synthesizing' AND NEW.stage = 'aborted')
    OR
      (OLD.stage = 'gate_verifying' AND NEW.stage = 'scouting')
    OR
      (OLD.stage = 'gate_verifying' AND NEW.stage = 'drafting')
    OR
      (OLD.stage = 'gate_verifying' AND NEW.stage = 'parallel_review')
    OR
      (OLD.stage = 'gate_verifying' AND NEW.stage = 'synthesizing')
    OR
      (OLD.stage = 'gate_verifying' AND NEW.stage = 'waiting_human_checkpoint')
    OR
      (OLD.stage = 'gate_verifying' AND NEW.stage = 'completed')
    OR
      (OLD.stage = 'gate_verifying' AND NEW.stage = 'aborted')
    OR
      (OLD.stage = 'waiting_human_checkpoint' AND NEW.stage = 'scouting')
    OR
      (OLD.stage = 'waiting_human_checkpoint' AND NEW.stage = 'drafting')
    OR
      (OLD.stage = 'waiting_human_checkpoint' AND NEW.stage = 'parallel_review')
    OR
      (OLD.stage = 'waiting_human_checkpoint' AND NEW.stage = 'synthesizing')
    OR
      (OLD.stage = 'waiting_human_checkpoint' AND NEW.stage = 'gate_verifying')
    OR
      (OLD.stage = 'waiting_human_checkpoint' AND NEW.stage = 'completed')
    OR
      (OLD.stage = 'waiting_human_checkpoint' AND NEW.stage = 'aborted')
  )
BEGIN
  SELECT RAISE(ABORT, 'collab_chains.stage illegal FSM transition');
END;

CREATE TRIGGER paired_devices_status_fsm_guard
BEFORE UPDATE OF status ON paired_devices
WHEN OLD.status != NEW.status
  AND NOT (
      (OLD.status = 'active' AND NEW.status = 'revoked')
  )
BEGIN
  SELECT RAISE(ABORT, 'paired_devices.status illegal FSM transition');
END;

CREATE TRIGGER ai_peer_requires_connector_ins
BEFORE INSERT ON principals
WHEN NOT ((NOT (NEW.principal_kind IS 'ai_peer') OR (NEW.connector_id IS NOT NULL AND ((SELECT enabled FROM peer_connectors WHERE connector_id = NEW.connector_id) IS 1 AND NEW.trust_zone IS (SELECT trust_zone FROM peer_connectors WHERE connector_id = NEW.connector_id)))))
BEGIN SELECT RAISE(ABORT, 'ai_peer must bind an enabled peer_connector and inherit its trust_zone'); END;

CREATE TRIGGER acp_owner_must_be_human_ins
BEFORE INSERT ON peer_connectors
WHEN NOT ((NOT (NEW.transport IS 'official_harness_acp') OR (SELECT principal_kind FROM principals WHERE principal_id = NEW.owner_principal_id) IS 'human'))
BEGIN SELECT RAISE(ABORT, 'official_harness_acp connector must bind a single human owner_principal_id'); END;

CREATE TRIGGER ai_peer_no_admin_ins
BEFORE INSERT ON project_members
WHEN NOT (((NOT ((NEW.role IS 'owner' OR NEW.role IS 'admin')) OR (SELECT principal_kind FROM principals WHERE principal_id = NEW.principal_id) IS 'human') AND (NOT (EXISTS (SELECT 1 FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.principal_id AND role = 'owner')) OR ((NEW.role IS 'owner' AND 1) OR EXISTS (SELECT 1 FROM project_members WHERE project_id = NEW.project_id AND role = 'owner' AND principal_id IS NOT NEW.principal_id)))))
BEGIN SELECT RAISE(ABORT, 'non-human principal cannot hold owner or admin role'); END;

CREATE TRIGGER project_last_owner_guard_del
BEFORE DELETE ON project_members
WHEN NOT ((NOT (OLD.role IS 'owner') OR ((0 AND 0) OR EXISTS (SELECT 1 FROM project_members WHERE project_id = OLD.project_id AND role = 'owner' AND principal_id IS NOT OLD.principal_id))))
BEGIN SELECT RAISE(ABORT, 'cannot delete last project owner'); END;

CREATE TRIGGER ai_peer_requires_connector_upd
BEFORE UPDATE ON principals
WHEN NOT ((NOT (NEW.principal_kind IS 'ai_peer') OR (NEW.connector_id IS NOT NULL AND ((SELECT enabled FROM peer_connectors WHERE connector_id = NEW.connector_id) IS 1 AND NEW.trust_zone IS (SELECT trust_zone FROM peer_connectors WHERE connector_id = NEW.connector_id)))))
BEGIN SELECT RAISE(ABORT, 'ai_peer must bind an enabled peer_connector and inherit its trust_zone'); END;

CREATE TRIGGER acp_owner_must_be_human_upd
BEFORE UPDATE OF owner_principal_id, transport ON peer_connectors
WHEN NOT ((NOT (NEW.transport IS 'official_harness_acp') OR (SELECT principal_kind FROM principals WHERE principal_id = NEW.owner_principal_id) IS 'human'))
BEGIN SELECT RAISE(ABORT, 'official_harness_acp connector must bind a single human owner_principal_id'); END;

CREATE TRIGGER ai_peer_no_admin_upd
BEFORE UPDATE OF role, principal_id, project_id ON project_members
WHEN NOT (((NOT ((NEW.role IS 'owner' OR NEW.role IS 'admin')) OR (SELECT principal_kind FROM principals WHERE principal_id = NEW.principal_id) IS 'human') AND (NOT (EXISTS (SELECT 1 FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.principal_id AND role = 'owner')) OR ((NEW.role IS 'owner' AND 1) OR EXISTS (SELECT 1 FROM project_members WHERE project_id = NEW.project_id AND role = 'owner' AND principal_id IS NOT NEW.principal_id)))))
BEGIN SELECT RAISE(ABORT, 'non-human principal cannot be promoted to owner or admin'); END;

CREATE TRIGGER project_last_owner_guard_upd
BEFORE UPDATE OF role, project_id, principal_id ON project_members
WHEN NOT ((NOT (OLD.role IS 'owner') OR ((NEW.role IS 'owner' AND NEW.project_id IS OLD.project_id) OR EXISTS (SELECT 1 FROM project_members WHERE project_id = OLD.project_id AND role = 'owner' AND principal_id IS NOT OLD.principal_id AND (NEW.project_id IS NOT OLD.project_id OR principal_id IS NOT NEW.principal_id)))))
BEGIN SELECT RAISE(ABORT, 'cannot demote or revoke last project owner'); END;

CREATE TRIGGER runs_initial_guard
BEFORE INSERT ON runs
WHEN NEW.status != 'queued' OR NEW.run_id IS NULL
  OR EXISTS (SELECT 1 FROM runs x WHERE x.rowid = NEW.rowid OR x.run_id = NEW.run_id
    OR (x.requester_principal_id,x.session_id,x.idempotency_key) = (NEW.requester_principal_id,NEW.session_id,NEW.idempotency_key))
BEGIN SELECT RAISE(ABORT, 'runs initial state or replacement'); END;

CREATE TRIGGER approvals_initial_guard
BEFORE INSERT ON approvals
WHEN NEW.status != 'pending' OR NEW.approval_id IS NULL
  OR EXISTS (SELECT 1 FROM approvals x WHERE x.rowid = NEW.rowid OR x.approval_id = NEW.approval_id
    OR x.challenge_id = NEW.challenge_id) OR NEW.consumed_by_effect_id IS NOT NULL
  OR (NEW.run_id IS NOT NULL AND NEW.run_id IS NOT NEW.run_id_audit)
BEGIN SELECT RAISE(ABORT, 'approvals initial state or replacement'); END;

CREATE TRIGGER external_effects_initial_guard
BEFORE INSERT ON external_effects
WHEN NEW.status != 'prepared' OR NEW.effect_id IS NULL
  OR EXISTS (SELECT 1 FROM external_effects x WHERE x.rowid = NEW.rowid OR x.effect_id = NEW.effect_id OR x.effect_idempotency_key = NEW.effect_idempotency_key)
BEGIN SELECT RAISE(ABORT, 'external_effects initial state or replacement'); END;

CREATE TRIGGER runs_identity_guard
BEFORE UPDATE ON runs
WHEN NEW.rowid IS NOT OLD.rowid
  OR NEW.run_id IS NOT OLD.run_id
  OR NEW.requester_principal_id IS NOT OLD.requester_principal_id
  OR NEW.session_id IS NOT OLD.session_id
  OR NEW.idempotency_key IS NOT OLD.idempotency_key
BEGIN SELECT RAISE(ABORT, 'immutable run identity'); END;

CREATE TRIGGER approvals_binding_guard
BEFORE UPDATE ON approvals
WHEN NEW.rowid IS NOT OLD.rowid
  OR NEW.approval_id IS NOT OLD.approval_id
  OR NEW.project_id IS NOT OLD.project_id
  OR NEW.run_id_audit IS NOT OLD.run_id_audit
  OR NEW.requested_by_principal IS NOT OLD.requested_by_principal
  OR NEW.required_role IS NOT OLD.required_role
  OR NEW.action_scope IS NOT OLD.action_scope
  OR NEW.decision_mode IS NOT OLD.decision_mode
  OR NEW.merge_policy_id IS NOT OLD.merge_policy_id
  OR NEW.connector_id IS NOT OLD.connector_id
  OR NEW.tool_name IS NOT OLD.tool_name
  OR NEW.side_effect_class IS NOT OLD.side_effect_class
  OR NEW.taint_source_summary IS NOT OLD.taint_source_summary
  OR NEW.target_resource IS NOT OLD.target_resource
  OR NEW.canonical_args_hash IS NOT OLD.canonical_args_hash
  OR NEW.command_preview IS NOT OLD.command_preview
  OR NEW.summary_sha256 IS NOT OLD.summary_sha256
  OR NEW.risk_score_bps IS NOT OLD.risk_score_bps
  OR NEW.idle_expires_at IS NOT OLD.idle_expires_at
  OR NEW.hard_expires_at IS NOT OLD.hard_expires_at
  OR (OLD.run_id IS NOT NEW.run_id AND (NEW.run_id IS NOT NULL OR OLD.run_id_audit IN ('manual','delegated','')
      OR EXISTS (SELECT 1 FROM runs WHERE run_id = OLD.run_id)))
  OR (OLD.status != 'pending' AND (NEW.approved_via_device_id IS NOT OLD.approved_via_device_id
  OR NEW.challenge_id IS NOT OLD.challenge_id
  OR NEW.assurance_proof_sha256 IS NOT OLD.assurance_proof_sha256
  OR NEW.auth_assurance IS NOT OLD.auth_assurance
  OR NEW.decided_by_principal IS NOT OLD.decided_by_principal
  OR NEW.decided_at IS NOT OLD.decided_at))
  OR (NEW.consumed_by_effect_id IS NOT OLD.consumed_by_effect_id AND
      (OLD.status != 'approved' OR OLD.consumed_by_effect_id IS NOT NULL))
  OR EXISTS (SELECT 1 FROM approvals x WHERE x.rowid != OLD.rowid AND
      (x.challenge_id = NEW.challenge_id OR x.consumed_by_effect_id = NEW.consumed_by_effect_id))
BEGIN SELECT RAISE(ABORT, 'immutable approval binding or consumption'); END;

CREATE TRIGGER external_effects_binding_guard
BEFORE UPDATE ON external_effects
WHEN NEW.rowid IS NOT OLD.rowid
  OR NEW.effect_id IS NOT OLD.effect_id
  OR NEW.effect_idempotency_key IS NOT OLD.effect_idempotency_key
  OR NEW.project_id IS NOT OLD.project_id
  OR NEW.run_id_audit IS NOT OLD.run_id_audit
  OR NEW.session_id_audit IS NOT OLD.session_id_audit
  OR NEW.connector_id IS NOT OLD.connector_id
  OR NEW.target_kind IS NOT OLD.target_kind
  OR NEW.approval_id IS NOT OLD.approval_id
  OR NEW.canonical_req_sha256 IS NOT OLD.canonical_req_sha256
  OR (OLD.target_kind != 'peer_dispatch' AND NEW.target_ref IS NOT OLD.target_ref)
  OR (NEW.run_id IS NOT OLD.run_id AND NEW.run_id IS NOT NULL)
  OR (OLD.status IN ('confirmed','failed','canceled_before_dispatch') AND (NEW.durable_payload_json IS NOT OLD.durable_payload_json
  OR NEW.lease_owner IS NOT OLD.lease_owner
  OR NEW.lease_expires_at IS NOT OLD.lease_expires_at))
  OR (OLD.status IN ('confirmed','failed','canceled_before_dispatch') AND
      (NEW.external_receipt_id IS NOT OLD.external_receipt_id AND (OLD.status != 'failed' OR OLD.external_receipt_id IS NOT NULL)))
BEGIN SELECT RAISE(ABORT, 'immutable effect binding or receipt'); END;

CREATE TRIGGER topic_share_item_bounds_ins
BEFORE INSERT ON topic_share_items
WHEN (NEW.scrubbed_tombstone = 1 AND NOT (NEW.artifact_id IS NULL
       AND NEW.excerpt_text = '[deleted_by_author]')) OR NOT EXISTS (SELECT 1 FROM topic_shares ts JOIN events e ON ts.share_id = NEW.share_id
     WHERE (e.event_id = NEW.source_event_id AND (ts.project_id = NEW.project_id AND (e.session_id = ts.source_session_id AND e.event_id <= ts.frozen_max_event_id))))
BEGIN SELECT RAISE(ABORT, 'topic_share_item source_event_id must belong to source_session and be <= frozen_max_event_id'); END;

CREATE TRIGGER topic_share_item_bounds_upd
BEFORE UPDATE OF share_id, project_id, source_event_id, artifact_id, excerpt_text, scrubbed_tombstone ON topic_share_items
WHEN NOT (NEW.scrubbed_tombstone = 1 AND NEW.artifact_id IS NULL
       AND NEW.excerpt_text = '[deleted_by_author]'
       AND NEW.share_id IS OLD.share_id AND NEW.project_id IS OLD.project_id
       AND NEW.source_event_id IS OLD.source_event_id) AND (NEW.scrubbed_tombstone = 1 OR OLD.scrubbed_tombstone = 1 OR NOT EXISTS (SELECT 1 FROM topic_shares ts JOIN events e ON ts.share_id = NEW.share_id
     WHERE (e.event_id = NEW.source_event_id AND (ts.project_id = NEW.project_id AND (e.session_id = ts.source_session_id AND e.event_id <= ts.frozen_max_event_id)))))
BEGIN SELECT RAISE(ABORT, 'topic_share_item must reference a valid<=frozen_max source_event and tombstones are irreversible'); END;

CREATE TRIGGER usage_ledger_joint_invariant_guard
BEFORE UPDATE ON usage_ledger
WHEN NEW.settled_micro_usd < 0
  OR NEW.settled_micro_usd > NEW.reserved_micro_usd
  OR typeof(NEW.settled_micro_usd) != 'integer' OR typeof(NEW.reserved_micro_usd) != 'integer'
  OR (NEW.state = 'reserved' AND NEW.settled_micro_usd != 0)
  OR (NEW.state = 'refunded' AND NEW.settled_micro_usd != 0)
  OR (NEW.state = 'settled_uncancelable_unknown' AND NEW.settled_micro_usd != NEW.reserved_micro_usd)
  OR NEW.reserved_micro_usd != OLD.reserved_micro_usd
  OR (OLD.state = 'settled' AND NEW.settled_micro_usd != OLD.settled_micro_usd)
  OR EXISTS (SELECT 1 FROM external_effects e WHERE NEW.state = 'refunded' AND e.external_receipt_id IN ('res:' || NEW.reservation_id, 'settled_unknown:' || NEW.reservation_id, 'reconciled:' || NEW.reservation_id)
           AND e.status IN ('confirmed', 'reconcile_required'))
BEGIN
  SELECT RAISE(ABORT, 'usage_ledger joint invariant violation');
END;

CREATE TRIGGER usage_ledger_joint_invariant_guard_ins
BEFORE INSERT ON usage_ledger
WHEN NEW.settled_micro_usd < 0
  OR NEW.settled_micro_usd > NEW.reserved_micro_usd
  OR typeof(NEW.settled_micro_usd) != 'integer' OR typeof(NEW.reserved_micro_usd) != 'integer'
  OR (NEW.state = 'reserved' AND NEW.settled_micro_usd != 0)
  OR (NEW.state = 'refunded' AND NEW.settled_micro_usd != 0)
  OR (NEW.state = 'settled_uncancelable_unknown' AND NEW.settled_micro_usd != NEW.reserved_micro_usd)
  OR EXISTS (SELECT 1 FROM external_effects e WHERE NEW.state = 'refunded' AND e.external_receipt_id IN ('res:' || NEW.reservation_id, 'settled_unknown:' || NEW.reservation_id, 'reconciled:' || NEW.reservation_id)
           AND e.status IN ('confirmed', 'reconcile_required'))
BEGIN
  SELECT RAISE(ABORT, 'usage_ledger joint invariant violation');
END;

CREATE TRIGGER external_effects_joint_guard
BEFORE UPDATE OF status,external_receipt_id ON external_effects
WHEN EXISTS (SELECT 1 FROM usage_ledger u WHERE u.reservation_id = substr(NEW.external_receipt_id, instr(NEW.external_receipt_id, ':')+1)
       AND u.state = 'refunded' AND NEW.external_receipt_id IN ('res:' || u.reservation_id, 'settled_unknown:' || u.reservation_id, 'reconciled:' || u.reservation_id)
           AND NEW.status IN ('confirmed', 'reconcile_required'))
BEGIN SELECT RAISE(ABORT, 'external_effects joint invariant violation'); END;

CREATE TRIGGER merge_queue_requires_approval_ins
AFTER INSERT ON merge_queue
WHEN NEW.status = 'merged'
BEGIN
  UPDATE approvals SET consumed_by_effect_id = 'merge:' || approval_id
   WHERE approval_id = (SELECT a.approval_id FROM approvals a WHERE (a.status = 'approved' AND (a.hard_expires_at > unixepoch() AND a.consumed_by_effect_id IS NULL))
     AND a.project_id = NEW.project_id AND a.action_scope = 'scm_merge' AND a.target_resource = NEW.pr_ref
     AND a.canonical_args_hash = (NEW.target_ref || '@' || NEW.head_sha) ORDER BY a.hard_expires_at,a.approval_id LIMIT 1);
  SELECT CASE WHEN changes() != 1 THEN RAISE(ABORT, 'merge_queue requires unused scm_merge approval') END;
END;

CREATE TRIGGER merge_queue_requires_approval_upd
AFTER UPDATE ON merge_queue
WHEN NEW.status = 'merged'
BEGIN
  SELECT CASE WHEN OLD.status = 'merged' AND (NEW.project_id IS NOT OLD.project_id
  OR NEW.position IS NOT OLD.position
  OR NEW.target_ref IS NOT OLD.target_ref
  OR NEW.pr_ref IS NOT OLD.pr_ref
  OR NEW.head_sha IS NOT OLD.head_sha) THEN RAISE(ABORT, 'immutable merged binding') END;
  UPDATE approvals SET consumed_by_effect_id = 'merge:' || approval_id
   WHERE OLD.status != 'merged' AND approval_id = (SELECT a.approval_id FROM approvals a WHERE (a.status = 'approved' AND (a.hard_expires_at > unixepoch() AND a.consumed_by_effect_id IS NULL))
     AND a.project_id = NEW.project_id AND a.action_scope = 'scm_merge' AND a.target_resource = NEW.pr_ref
     AND a.canonical_args_hash = (NEW.target_ref || '@' || NEW.head_sha) ORDER BY a.hard_expires_at,a.approval_id LIMIT 1);
  SELECT CASE WHEN OLD.status != 'merged' AND changes() != 1 THEN RAISE(ABORT, 'merge_queue requires unused scm_merge approval') END;
END;

CREATE TRIGGER release_claim_approval
AFTER INSERT ON release_ledgers
BEGIN
  UPDATE approvals SET consumed_by_effect_id = 'release:' || NEW.release_id WHERE approval_id = NEW.approval_id AND consumed_by_effect_id IS NULL;
  SELECT CASE WHEN changes() != 1 THEN RAISE(ABORT, 'release approval already consumed') END;
END;

CREATE TRIGGER peer_dispatch_egress_guard_ins
BEFORE INSERT ON external_effects
WHEN NEW.target_kind = 'peer_dispatch'
  AND NOT EXISTS (
    SELECT 1 FROM peer_connectors c JOIN projects p ON p.id = NEW.project_id
    LEFT JOIN runs r ON r.run_id = NEW.run_id
    WHERE c.connector_id = NEW.connector_id
      AND ((((((c.auth_kind = 'api_key' OR c.auth_kind = 'oauth2') OR c.auth_kind = 'mtls') OR c.auth_kind = 'hmac') OR c.auth_kind = 'vendor_cli_login') OR c.auth_kind = 'none_loopback') AND ((((c.transport = 'vendor_api' OR c.transport = 'a2a') AND c.trust_zone = 'external_cloud') OR (c.transport = 'official_harness_acp' AND (c.trust_zone = 'external_cloud' AND (NOT (c.owner_principal_id = '') AND c.auth_kind = 'vendor_cli_login')))) OR ((c.transport = 'signed_gateway' AND (c.trust_zone = 'trusted_lan' OR c.trust_zone = 'external_cloud')) OR (c.transport = 'local' AND (c.trust_zone = 'trusted_lan' OR (c.trust_zone = 'loopback' AND c.auth_kind = 'none_loopback'))))))
      AND (c.enabled = 1 AND ((NOT (c.trust_zone = 'external_cloud') OR (p.inference_egress = 'cloud_allowed' AND (p.channel_connector_egress = 'allowlisted' OR p.channel_connector_egress = 'standard'))) AND (NOT (c.transport = 'official_harness_acp') OR (NOT (NEW.run_id = '') AND (NOT (c.owner_principal_id = '') AND (r.requester_principal_id = c.owner_principal_id))))))
  )
BEGIN
  SELECT RAISE(ABORT, 'peer_dispatch connector, egress or binding rejected');
END;

CREATE TRIGGER peer_dispatch_egress_guard_upd
BEFORE UPDATE OF status, project_id, target_kind, target_ref, connector_id, run_id, run_id_audit, canonical_req_sha256 ON external_effects
WHEN (OLD.target_kind = 'peer_dispatch' OR NEW.target_kind = 'peer_dispatch')
  AND NOT ((NEW.project_id IS OLD.project_id
    AND NEW.target_kind IS OLD.target_kind
    AND NEW.target_ref IS OLD.target_ref
    AND NEW.connector_id IS OLD.connector_id
    AND NEW.run_id IS OLD.run_id
    AND NEW.run_id_audit IS OLD.run_id_audit
    AND NEW.canonical_req_sha256 IS OLD.canonical_req_sha256) AND ((NEW.status = 'failed' OR NEW.status = 'canceled_before_dispatch') OR (((OLD.status = 'dispatched_unknown' OR OLD.status = 'reconcile_required') AND ((NEW.status = 'dispatched_unknown' OR NEW.status = 'reconcile_required') OR NEW.status = 'confirmed')) OR EXISTS (
    SELECT 1 FROM peer_connectors c JOIN projects p ON p.id = NEW.project_id
    LEFT JOIN runs r ON r.run_id = NEW.run_id
    WHERE c.connector_id = NEW.connector_id
      AND ((((((c.auth_kind = 'api_key' OR c.auth_kind = 'oauth2') OR c.auth_kind = 'mtls') OR c.auth_kind = 'hmac') OR c.auth_kind = 'vendor_cli_login') OR c.auth_kind = 'none_loopback') AND ((((c.transport = 'vendor_api' OR c.transport = 'a2a') AND c.trust_zone = 'external_cloud') OR (c.transport = 'official_harness_acp' AND (c.trust_zone = 'external_cloud' AND (NOT (c.owner_principal_id = '') AND c.auth_kind = 'vendor_cli_login')))) OR ((c.transport = 'signed_gateway' AND (c.trust_zone = 'trusted_lan' OR c.trust_zone = 'external_cloud')) OR (c.transport = 'local' AND (c.trust_zone = 'trusted_lan' OR (c.trust_zone = 'loopback' AND c.auth_kind = 'none_loopback'))))))
      AND (c.enabled = 1 AND ((NOT (c.trust_zone = 'external_cloud') OR (p.inference_egress = 'cloud_allowed' AND (p.channel_connector_egress = 'allowlisted' OR p.channel_connector_egress = 'standard'))) AND (NOT (c.transport = 'official_harness_acp') OR (NOT (NEW.run_id = '') AND (NOT (c.owner_principal_id = '') AND (r.requester_principal_id = c.owner_principal_id))))))
  ))))
BEGIN
  SELECT RAISE(ABORT, 'peer_dispatch connector, egress or binding rejected');
END;

CREATE TRIGGER approvals_human_role_guard_ins
BEFORE INSERT ON approvals
WHEN NEW.status = 'approved' OR NEW.decided_by_principal IS NOT NULL
BEGIN
  SELECT CASE
    WHEN NEW.decided_by_principal IS NULL OR NOT (COALESCE((SELECT principal_kind FROM principals WHERE principal_id = NEW.decided_by_principal), '') = 'human' AND (((COALESCE(NEW.required_role, '') = 'owner' OR ((COALESCE(NEW.action_scope, '') = 'scm_merge' OR COALESCE(NEW.action_scope, '') = 'scm_release') OR COALESCE(NEW.action_scope, '') = 'trust_core_override')) AND COALESCE((SELECT role FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.decided_by_principal), '') = 'owner') OR (NOT ((COALESCE(NEW.required_role, '') = 'owner' OR ((COALESCE(NEW.action_scope, '') = 'scm_merge' OR COALESCE(NEW.action_scope, '') = 'scm_release') OR COALESCE(NEW.action_scope, '') = 'trust_core_override'))) AND ((COALESCE(NEW.required_role, '') = 'admin' AND (COALESCE((SELECT role FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.decided_by_principal), '') = 'owner' OR COALESCE((SELECT role FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.decided_by_principal), '') = 'admin')) OR (COALESCE(NEW.required_role, '') = 'member' AND ((COALESCE((SELECT role FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.decided_by_principal), '') = 'owner' OR COALESCE((SELECT role FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.decided_by_principal), '') = 'admin') OR COALESCE((SELECT role FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.decided_by_principal), '') = 'member'))))))
    THEN RAISE(ABORT, 'only an authorized human principal with required project role can decide approvals')
    WHEN NOT ((NEW.approved_via_device_id IS NULL OR EXISTS (SELECT 1 FROM paired_devices pd WHERE pd.device_id = NEW.approved_via_device_id AND pd.principal_id = NEW.decided_by_principal AND pd.status = 'active')) AND ((NOT ((COALESCE(NEW.status, '') = 'approved' AND (COALESCE(NEW.decision_mode, '') = 'interactive' AND ((COALESCE(NEW.risk_score_bps, 0) >= 7500) OR ((COALESCE(NEW.action_scope, '') = 'scm_merge' OR COALESCE(NEW.action_scope, '') = 'scm_release') OR COALESCE(NEW.action_scope, '') = 'trust_core_override'))))) OR ((COALESCE(NEW.auth_assurance, '') = 'hardware_biometric' OR COALESCE(NEW.auth_assurance, '') = 'hardware_biometric_visual_diff') AND ((NEW.approved_via_device_id IS NOT NULL AND COALESCE((SELECT biometric_capable FROM paired_devices WHERE device_id = NEW.approved_via_device_id), 0) = 1) AND ((COALESCE(length(NEW.assurance_proof_sha256), 0) >= 16) AND (NEW.challenge_id IS NOT NULL AND EXISTS (SELECT 1 FROM approval_challenges ac WHERE ac.challenge_id = NEW.challenge_id AND ac.target_approval_id = NEW.approval_id AND ac.project_id = NEW.project_id AND ac.device_id = NEW.approved_via_device_id AND ac.action_scope = NEW.action_scope AND ac.target_resource = NEW.target_resource AND ac.canonical_args_hash = NEW.canonical_args_hash AND ac.summary_sha256 = NEW.summary_sha256 AND ac.consumed_by_approval_id IS NULL AND NEW.decided_at IS NOT NULL AND NEW.decided_at <= ac.expires_at)))))) AND (NOT ((COALESCE(NEW.status, '') = 'approved' AND COALESCE(NEW.action_scope, '') = 'trust_core_override')) OR (COALESCE(NEW.auth_assurance, '') = 'hardware_biometric_visual_diff' AND (NEW.approved_via_device_id IS NOT NULL AND COALESCE((SELECT visual_diff_capable FROM paired_devices WHERE device_id = NEW.approved_via_device_id), 0) = 1)))))
    THEN RAISE(ABORT, 'interactive approval violates active device ownership, high-risk biometric challenge, proof length, or visual_diff_capable requirement')
    WHEN NOT (NOT (COALESCE(NEW.decision_mode, '') = 'delegated_policy') OR (COALESCE(NEW.auth_assurance, '') = 'delegated_policy' AND ((((COALESCE(NEW.action_scope, '') = 'scm_issue' OR COALESCE(NEW.action_scope, '') = 'scm_pr') OR COALESCE(NEW.action_scope, '') = 'scm_merge') OR COALESCE(NEW.action_scope, '') = 'scm_release') AND ((NEW.merge_policy_id IS NOT NULL AND EXISTS (SELECT 1 FROM merge_policies mp WHERE mp.policy_id = NEW.merge_policy_id AND mp.project_id = NEW.project_id AND mp.approved_by_principal = NEW.decided_by_principal AND mp.revoked = 0 AND COALESCE(NEW.decided_at, 0) <= mp.expires_at)) AND (NOT (COALESCE(NEW.action_scope, '') = 'scm_release') OR (COALESCE((SELECT allowed_actions FROM merge_policies WHERE policy_id = NEW.merge_policy_id), '') = 'merge_and_release' AND ((NEW.run_id IS NOT NULL) AND NOT (COALESCE((SELECT taint_class FROM runs WHERE run_id = NEW.run_id), '') = 'external'))))))))
    THEN RAISE(ABORT, 'delegated_policy approval violates scope, approver, expiry, merge_and_release, or external-taint restriction')
  END;
  UPDATE approval_challenges SET consumed_by_approval_id = NEW.approval_id
   WHERE NEW.status = 'approved' AND NEW.challenge_id IS NOT NULL AND challenge_id = NEW.challenge_id AND consumed_by_approval_id IS NULL;
END;

CREATE TRIGGER approvals_human_role_guard_upd
BEFORE UPDATE ON approvals
WHEN NEW.status = 'approved' OR NEW.decided_by_principal IS NOT NULL
BEGIN
  SELECT CASE
    WHEN NEW.decided_by_principal IS NULL OR NOT (COALESCE((SELECT principal_kind FROM principals WHERE principal_id = NEW.decided_by_principal), '') = 'human' AND (((COALESCE(NEW.required_role, '') = 'owner' OR ((COALESCE(NEW.action_scope, '') = 'scm_merge' OR COALESCE(NEW.action_scope, '') = 'scm_release') OR COALESCE(NEW.action_scope, '') = 'trust_core_override')) AND COALESCE((SELECT role FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.decided_by_principal), '') = 'owner') OR (NOT ((COALESCE(NEW.required_role, '') = 'owner' OR ((COALESCE(NEW.action_scope, '') = 'scm_merge' OR COALESCE(NEW.action_scope, '') = 'scm_release') OR COALESCE(NEW.action_scope, '') = 'trust_core_override'))) AND ((COALESCE(NEW.required_role, '') = 'admin' AND (COALESCE((SELECT role FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.decided_by_principal), '') = 'owner' OR COALESCE((SELECT role FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.decided_by_principal), '') = 'admin')) OR (COALESCE(NEW.required_role, '') = 'member' AND ((COALESCE((SELECT role FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.decided_by_principal), '') = 'owner' OR COALESCE((SELECT role FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.decided_by_principal), '') = 'admin') OR COALESCE((SELECT role FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.decided_by_principal), '') = 'member'))))))
    THEN RAISE(ABORT, 'only an authorized human principal with required project role can decide approvals')
    WHEN NOT ((NEW.approved_via_device_id IS NULL OR EXISTS (SELECT 1 FROM paired_devices pd WHERE pd.device_id = NEW.approved_via_device_id AND pd.principal_id = NEW.decided_by_principal AND pd.status = 'active')) AND ((NOT ((COALESCE(NEW.status, '') = 'approved' AND (COALESCE(NEW.decision_mode, '') = 'interactive' AND ((COALESCE(NEW.risk_score_bps, 0) >= 7500) OR ((COALESCE(NEW.action_scope, '') = 'scm_merge' OR COALESCE(NEW.action_scope, '') = 'scm_release') OR COALESCE(NEW.action_scope, '') = 'trust_core_override'))))) OR ((COALESCE(NEW.auth_assurance, '') = 'hardware_biometric' OR COALESCE(NEW.auth_assurance, '') = 'hardware_biometric_visual_diff') AND ((NEW.approved_via_device_id IS NOT NULL AND COALESCE((SELECT biometric_capable FROM paired_devices WHERE device_id = NEW.approved_via_device_id), 0) = 1) AND ((COALESCE(length(NEW.assurance_proof_sha256), 0) >= 16) AND (NEW.challenge_id IS NOT NULL AND EXISTS (SELECT 1 FROM approval_challenges ac WHERE ac.challenge_id = NEW.challenge_id AND ac.target_approval_id = NEW.approval_id AND ac.project_id = NEW.project_id AND ac.device_id = NEW.approved_via_device_id AND ac.action_scope = NEW.action_scope AND ac.target_resource = NEW.target_resource AND ac.canonical_args_hash = NEW.canonical_args_hash AND ac.summary_sha256 = NEW.summary_sha256 AND (ac.consumed_by_approval_id IS NULL OR ac.consumed_by_approval_id = NEW.approval_id) AND NEW.decided_at IS NOT NULL AND NEW.decided_at <= ac.expires_at)))))) AND (NOT ((COALESCE(NEW.status, '') = 'approved' AND COALESCE(NEW.action_scope, '') = 'trust_core_override')) OR (COALESCE(NEW.auth_assurance, '') = 'hardware_biometric_visual_diff' AND (NEW.approved_via_device_id IS NOT NULL AND COALESCE((SELECT visual_diff_capable FROM paired_devices WHERE device_id = NEW.approved_via_device_id), 0) = 1)))))
    THEN RAISE(ABORT, 'interactive approval violates active device ownership, high-risk biometric challenge, proof length, or visual_diff_capable requirement')
    WHEN NOT (NOT (COALESCE(NEW.decision_mode, '') = 'delegated_policy') OR (COALESCE(NEW.auth_assurance, '') = 'delegated_policy' AND ((((COALESCE(NEW.action_scope, '') = 'scm_issue' OR COALESCE(NEW.action_scope, '') = 'scm_pr') OR COALESCE(NEW.action_scope, '') = 'scm_merge') OR COALESCE(NEW.action_scope, '') = 'scm_release') AND ((NEW.merge_policy_id IS NOT NULL AND EXISTS (SELECT 1 FROM merge_policies mp WHERE mp.policy_id = NEW.merge_policy_id AND mp.project_id = NEW.project_id AND mp.approved_by_principal = NEW.decided_by_principal AND mp.revoked = 0 AND COALESCE(NEW.decided_at, 0) <= mp.expires_at)) AND (NOT (COALESCE(NEW.action_scope, '') = 'scm_release') OR (COALESCE((SELECT allowed_actions FROM merge_policies WHERE policy_id = NEW.merge_policy_id), '') = 'merge_and_release' AND ((NEW.run_id IS NOT NULL) AND NOT (COALESCE((SELECT taint_class FROM runs WHERE run_id = NEW.run_id), '') = 'external'))))))))
    THEN RAISE(ABORT, 'delegated_policy approval violates scope, approver, expiry, merge_and_release, or external-taint restriction')
  END;
  UPDATE approval_challenges SET consumed_by_approval_id = NEW.approval_id
   WHERE NEW.status = 'approved' AND NEW.challenge_id IS NOT NULL AND challenge_id = NEW.challenge_id AND consumed_by_approval_id IS NULL;
END;

CREATE TRIGGER paired_device_guard_ins
BEFORE INSERT ON paired_devices
WHEN NOT (COALESCE((SELECT principal_kind FROM principals WHERE principal_id = NEW.principal_id), '') = 'human' AND NOT ((COALESCE(NEW.device_kind, '') = 'biometric_wearable' AND (COALESCE(NEW.visual_diff_capable, 0) = 1))))
BEGIN
  SELECT RAISE(ABORT, 'paired_devices must belong to human and biometric_wearable cannot claim visual_diff_capable=1');
END;

CREATE TRIGGER paired_device_guard_upd
BEFORE UPDATE ON paired_devices
WHEN NOT (COALESCE((SELECT principal_kind FROM principals WHERE principal_id = NEW.principal_id), '') = 'human' AND NOT ((COALESCE(NEW.device_kind, '') = 'biometric_wearable' AND (COALESCE(NEW.visual_diff_capable, 0) = 1))))
BEGIN
  SELECT RAISE(ABORT, 'paired_devices must belong to human and biometric_wearable cannot claim visual_diff_capable=1');
END;

CREATE TRIGGER owner_playbook_guard_ins
BEFORE INSERT ON owner_playbooks
WHEN NOT (COALESCE((SELECT principal_kind FROM principals WHERE principal_id = NEW.owner_principal_id), '') = 'human' AND (COALESCE((SELECT role FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.owner_principal_id), '') = 'owner' AND ((COALESCE(NEW.max_risk_score_bps, -1) >= 0) AND ((COALESCE(NEW.max_risk_score_bps, 9000) <= 8999) AND ((COALESCE(NEW.require_biometric, 0) = 1) OR (COALESCE(NEW.max_risk_score_bps, 9000) < 2500))))))
BEGIN
  SELECT RAISE(ABORT, 'owner_playbooks requires an active human owner and require_biometric=1 for >=2500 bps');
END;

CREATE TRIGGER owner_playbook_guard_upd
BEFORE UPDATE ON owner_playbooks
WHEN NOT (COALESCE((SELECT principal_kind FROM principals WHERE principal_id = NEW.owner_principal_id), '') = 'human' AND (COALESCE((SELECT role FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.owner_principal_id), '') = 'owner' AND ((COALESCE(NEW.max_risk_score_bps, -1) >= 0) AND ((COALESCE(NEW.max_risk_score_bps, 9000) <= 8999) AND ((COALESCE(NEW.require_biometric, 0) = 1) OR (COALESCE(NEW.max_risk_score_bps, 9000) < 2500))))))
BEGIN
  SELECT RAISE(ABORT, 'owner_playbooks requires an active human owner and require_biometric=1 for >=2500 bps');
END;

CREATE TRIGGER merge_policy_owner_only_ins
BEFORE INSERT ON merge_policies
WHEN NOT (COALESCE((SELECT principal_kind FROM principals WHERE principal_id = NEW.approved_by_principal), '') = 'human' AND (COALESCE((SELECT role FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.approved_by_principal), '') = 'owner' AND (NOT ((COALESCE(NEW.touches_trust_core, 1) != 0)) AND ((COALESCE(NEW.max_diff_lines, 0) > 0) AND (COALESCE(NEW.created_at, -1) >= 0 AND NEW.expires_at > NEW.created_at AND (NEW.expires_at - NEW.created_at) <= 2592000)))))
BEGIN
  SELECT RAISE(ABORT, 'merge_policy must be approved by an active human project owner');
END;

CREATE TRIGGER merge_policy_owner_only_upd
BEFORE UPDATE ON merge_policies
WHEN NEW.revoked = 0 AND NOT (COALESCE((SELECT principal_kind FROM principals WHERE principal_id = NEW.approved_by_principal), '') = 'human' AND (COALESCE((SELECT role FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.approved_by_principal), '') = 'owner' AND (NOT ((COALESCE(NEW.touches_trust_core, 1) != 0)) AND ((COALESCE(NEW.max_diff_lines, 0) > 0) AND (COALESCE(NEW.created_at, -1) >= 0 AND NEW.expires_at > NEW.created_at AND (NEW.expires_at - NEW.created_at) <= 2592000)))))
BEGIN
  SELECT RAISE(ABORT, 'active merge_policy requires an active human project owner');
END;

CREATE TRIGGER owner_change_revokes_merge_policies
AFTER UPDATE OF role ON project_members
WHEN OLD.role = 'owner' AND NEW.role IS NOT 'owner'
BEGIN
  UPDATE merge_policies SET revoked = 1
   WHERE project_id = NEW.project_id AND approved_by_principal = NEW.principal_id;
END;

CREATE TRIGGER chain_lead_editor_guard_ins
BEFORE INSERT ON collab_chains
WHEN (NEW.lead_editor_principal_id IS NOT NULL
      AND (SELECT collab_role FROM space_members WHERE session_id = NEW.session_id AND principal_id = NEW.lead_editor_principal_id) IS NOT 'lead_editor')
  OR (NEW.lead_editor_principal_id IS NOT NULL
      AND (SELECT pc.model_family FROM principals p JOIN peer_connectors pc ON pc.connector_id = p.connector_id WHERE p.principal_id = NEW.lead_editor_principal_id) IS NOT NULL
      AND NEW.lead_model_family IS NOT (SELECT pc.model_family FROM principals p JOIN peer_connectors pc ON pc.connector_id = p.connector_id WHERE p.principal_id = NEW.lead_editor_principal_id))
BEGIN SELECT RAISE(ABORT, 'lead_editor_principal_id must be space lead_editor and lead_model_family must match connector'); END;

CREATE TRIGGER chain_lead_editor_guard_upd
BEFORE UPDATE OF lead_editor_principal_id, lead_model_family, editor_epoch ON collab_chains
BEGIN
  SELECT CASE
    WHEN NEW.editor_epoch < OLD.editor_epoch
    THEN RAISE(ABORT, 'collab_chains.editor_epoch must not decrease')
    WHEN NEW.lead_editor_principal_id IS NOT NULL
      AND (SELECT collab_role FROM space_members WHERE session_id = NEW.session_id AND principal_id = NEW.lead_editor_principal_id) IS NOT 'lead_editor'
    THEN RAISE(ABORT, 'lead_editor_principal_id must hold collab_role=lead_editor in space_members')
    WHEN NEW.lead_editor_principal_id IS NOT NULL
      AND (SELECT pc.model_family FROM principals p JOIN peer_connectors pc ON pc.connector_id = p.connector_id WHERE p.principal_id = NEW.lead_editor_principal_id) IS NOT NULL
      AND NEW.lead_model_family IS NOT (SELECT pc.model_family FROM principals p JOIN peer_connectors pc ON pc.connector_id = p.connector_id WHERE p.principal_id = NEW.lead_editor_principal_id)
    THEN RAISE(ABORT, 'lead_model_family must match bound peer_connector model_family')
    WHEN NEW.lead_editor_principal_id IS NOT OLD.lead_editor_principal_id
      AND NEW.editor_epoch <= OLD.editor_epoch
    THEN RAISE(ABORT, 'changing lead_editor_principal_id requires incrementing editor_epoch')
  END;
END;

CREATE TRIGGER verdict_guard_ins
BEFORE INSERT ON review_verdicts
BEGIN
  SELECT CASE
    WHEN (
      SELECT sm.collab_role FROM space_members sm
      JOIN collab_chains cc ON cc.session_id = sm.session_id AND cc.project_id = sm.project_id
      WHERE cc.chain_id = NEW.chain_id AND sm.principal_id = NEW.reviewer_principal_id
    ) IS NOT 'reviewer'
    OR NEW.reviewer_principal_id IS (SELECT lead_principal_id FROM collab_rounds WHERE chain_id = NEW.chain_id AND round_no = NEW.round_no)
    THEN RAISE(ABORT, 'reviewer_principal_id must hold collab_role=reviewer and cannot self-review')
    WHEN NEW.model_family IS NOT COALESCE(
      (SELECT pc.model_family FROM principals p JOIN peer_connectors pc ON pc.connector_id = p.connector_id WHERE p.principal_id = NEW.reviewer_principal_id),
      (SELECT rmf.model_family FROM run_model_families rmf WHERE rmf.chain_id = NEW.chain_id AND rmf.principal_id = NEW.reviewer_principal_id)
    )
    THEN RAISE(ABORT, 'review_verdicts.model_family must match bound peer_connector or recorded run_model_families')
  END;
END;

CREATE TRIGGER verdict_guard_upd
BEFORE UPDATE ON review_verdicts
BEGIN
  SELECT CASE
    WHEN (
      SELECT sm.collab_role FROM space_members sm
      JOIN collab_chains cc ON cc.session_id = sm.session_id AND cc.project_id = sm.project_id
      WHERE cc.chain_id = NEW.chain_id AND sm.principal_id = NEW.reviewer_principal_id
    ) IS NOT 'reviewer'
    OR NEW.reviewer_principal_id IS (SELECT lead_principal_id FROM collab_rounds WHERE chain_id = NEW.chain_id AND round_no = NEW.round_no)
    THEN RAISE(ABORT, 'reviewer_principal_id must hold collab_role=reviewer and cannot self-review')
    WHEN NEW.model_family IS NOT COALESCE(
      (SELECT pc.model_family FROM principals p JOIN peer_connectors pc ON pc.connector_id = p.connector_id WHERE p.principal_id = NEW.reviewer_principal_id),
      (SELECT rmf.model_family FROM run_model_families rmf WHERE rmf.chain_id = NEW.chain_id AND rmf.principal_id = NEW.reviewer_principal_id)
    )
    THEN RAISE(ABORT, 'review_verdicts.model_family must match bound peer_connector or recorded run_model_families')
  END;
END;

CREATE TRIGGER collab_round_guard_ins
BEFORE INSERT ON collab_rounds
WHEN NEW.lead_principal_id IS NOT (SELECT lead_editor_principal_id FROM collab_chains WHERE chain_id = NEW.chain_id)
  OR NEW.lead_model_family IS NOT (SELECT lead_model_family FROM collab_chains WHERE chain_id = NEW.chain_id)
  OR (
       (SELECT pc.model_family FROM principals p JOIN peer_connectors pc ON pc.connector_id = p.connector_id WHERE p.principal_id = NEW.lead_principal_id) IS NOT NULL
       AND NEW.lead_model_family IS NOT (SELECT pc.model_family FROM principals p JOIN peer_connectors pc ON pc.connector_id = p.connector_id WHERE p.principal_id = NEW.lead_principal_id)
     )
  OR (
       (SELECT pc.model_family FROM principals p JOIN peer_connectors pc ON pc.connector_id = p.connector_id WHERE p.principal_id = NEW.lead_principal_id) IS NULL
       AND EXISTS (SELECT 1 FROM run_model_families WHERE chain_id = NEW.chain_id AND principal_id = NEW.lead_principal_id)
       AND NEW.lead_model_family IS NOT (SELECT model_family FROM run_model_families WHERE chain_id = NEW.chain_id AND principal_id = NEW.lead_principal_id)
     )
BEGIN SELECT RAISE(ABORT, 'collab_rounds lead_principal_id and lead_model_family must match chain lead and bound model family'); END;

CREATE TRIGGER collab_round_immutable
BEFORE UPDATE ON collab_rounds
BEGIN SELECT RAISE(ABORT, 'collab_rounds rows are immutable; open round_no + 1'); END;

CREATE TRIGGER release_recheck_auto_yank
AFTER INSERT ON release_rechecks
WHEN NEW.check_status != 'passed'
BEGIN
  UPDATE release_ledgers
     SET release_stage = 'yanked', post_release_smoke_status = 'yanked'
   WHERE release_id = NEW.release_id AND release_stage = 'published';
END;

CREATE TRIGGER release_ledger_guard_ins
BEFORE INSERT ON release_ledgers
BEGIN
  SELECT CASE
    WHEN (NEW.published_at IS NOT NULL AND NOT (NEW.release_stage = 'published'))
    THEN RAISE(ABORT, 'published_at must record the first publication')
    WHEN EXISTS (SELECT 1 FROM release_ledgers l WHERE (l.release_stage = 'published' OR l.published_at IS NOT NULL)
      AND (l.rowid = NEW.rowid OR l.release_id = NEW.release_id
        OR (l.project_id = NEW.project_id AND l.semver_tag = NEW.semver_tag)))
    THEN RAISE(ABORT, 'published release cannot be replaced')
    WHEN NOT EXISTS (
      SELECT 1 FROM approvals a
       WHERE a.approval_id = NEW.approval_id AND a.project_id = NEW.project_id
         AND a.action_scope = 'scm_release' AND (a.status = 'approved' AND (a.hard_expires_at > unixepoch() AND a.consumed_by_effect_id IS NULL))
         AND a.target_resource = 'tag:' || NEW.semver_tag
    )
    THEN RAISE(ABORT, 'release_ledgers requires an approved scm_release approval for the same project and semver_tag')
    WHEN NEW.release_stage = 'published'
      AND (SELECT COUNT(*) FROM release_asset_receipts WHERE release_id = NEW.release_id AND upload_status = 'smoke_verified') < 5
    THEN RAISE(ABORT, 'cannot mark release published until all 5 Tier-1 target assets are smoke_verified')
  END;
END;

CREATE TRIGGER release_ledger_guard_upd
BEFORE UPDATE ON release_ledgers
BEGIN
  SELECT CASE
    WHEN ((OLD.published_at IS NOT NULL AND NEW.published_at IS NOT OLD.published_at) OR (NOT (OLD.published_at IS NOT NULL) AND (NEW.published_at IS NOT NULL AND NOT (NEW.release_stage = 'published'))))
    THEN RAISE(ABORT, 'published_at must record the first publication')
    WHEN (OLD.release_stage = 'published' OR OLD.published_at IS NOT NULL) AND (NEW.release_id IS NOT OLD.release_id
      OR NEW.project_id IS NOT OLD.project_id OR NEW.semver_tag IS NOT OLD.semver_tag)
    THEN RAISE(ABORT, 'published release identity is immutable')
    WHEN EXISTS (SELECT 1 FROM release_ledgers l WHERE (l.release_stage = 'published' OR l.published_at IS NOT NULL) AND l.rowid != OLD.rowid
      AND (l.rowid = NEW.rowid OR l.release_id = NEW.release_id
        OR (l.project_id = NEW.project_id AND l.semver_tag = NEW.semver_tag)))
    THEN RAISE(ABORT, 'published release cannot be replaced')
    WHEN NOT EXISTS (
      SELECT 1 FROM approvals a
       WHERE a.approval_id = NEW.approval_id AND a.project_id = NEW.project_id
         AND a.action_scope = 'scm_release' AND a.status = 'approved' AND a.consumed_by_effect_id = 'release:' || OLD.release_id
         AND NEW.release_id IS OLD.release_id AND NEW.approval_id IS OLD.approval_id AND NEW.project_id IS OLD.project_id
         AND NEW.semver_tag IS OLD.semver_tag AND NEW.tag_target_commit_sha IS OLD.tag_target_commit_sha
         AND NEW.merge_commit_sha IS OLD.merge_commit_sha AND NEW.pr_verified_commit_sha IS OLD.pr_verified_commit_sha
         AND (NEW.release_stage IN ('yanked',OLD.release_stage) OR a.hard_expires_at > unixepoch())
         AND a.target_resource = 'tag:' || NEW.semver_tag
    )
    THEN RAISE(ABORT, 'release_ledgers requires an approved scm_release approval for the same project and semver_tag')
    WHEN NEW.release_stage = 'published'
      AND (SELECT COUNT(*) FROM release_asset_receipts WHERE release_id = NEW.release_id AND upload_status = 'smoke_verified') < 5
    THEN RAISE(ABORT, 'cannot mark release published until all 5 Tier-1 target assets are smoke_verified')
  END;
END;

CREATE TRIGGER release_ledger_after_publish_del_guard
BEFORE DELETE ON release_ledgers
WHEN (OLD.release_stage = 'published' OR OLD.published_at IS NOT NULL)
BEGIN SELECT RAISE(ABORT, 'published release cannot be deleted'); END;

CREATE TRIGGER release_receipt_after_publish_ins_guard
BEFORE INSERT ON release_asset_receipts
WHEN EXISTS (SELECT 1 FROM release_ledgers l WHERE l.release_id = NEW.release_id AND (l.release_stage = 'published' OR l.published_at IS NOT NULL))
  OR EXISTS (SELECT 1 FROM release_asset_receipts r JOIN release_ledgers l ON l.release_id = r.release_id
              WHERE r.rowid = NEW.rowid AND (l.release_stage = 'published' OR l.published_at IS NOT NULL))
BEGIN SELECT RAISE(ABORT, 'published release_asset_receipts are immutable; record post-publish checks in release_rechecks'); END;

CREATE TRIGGER release_receipt_after_publish_guard
BEFORE UPDATE ON release_asset_receipts
WHEN EXISTS (SELECT 1 FROM release_ledgers l WHERE l.release_id = OLD.release_id AND (l.release_stage = 'published' OR l.published_at IS NOT NULL))
  OR EXISTS (SELECT 1 FROM release_ledgers l WHERE l.release_id = NEW.release_id AND (l.release_stage = 'published' OR l.published_at IS NOT NULL))
  OR EXISTS (SELECT 1 FROM release_asset_receipts r JOIN release_ledgers l ON l.release_id = r.release_id
              WHERE r.rowid = NEW.rowid AND (l.release_stage = 'published' OR l.published_at IS NOT NULL))
BEGIN SELECT RAISE(ABORT, 'published release_asset_receipts are immutable; record post-publish checks in release_rechecks'); END;

CREATE TRIGGER release_receipt_after_publish_del_guard
BEFORE DELETE ON release_asset_receipts
WHEN EXISTS (SELECT 1 FROM release_ledgers l WHERE l.release_id = OLD.release_id AND (l.release_stage = 'published' OR l.published_at IS NOT NULL))
BEGIN SELECT RAISE(ABORT, 'published release_asset_receipts cannot be deleted'); END;

CREATE TRIGGER space_member_guard_ins
BEFORE INSERT ON space_members
WHEN NOT (EXISTS (SELECT 1 FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.principal_id AND role IN ('owner','admin','member','reviewer','viewer')) AND ((NOT (COALESCE((SELECT trust_zone FROM principals WHERE principal_id = NEW.principal_id), '') = 'external_cloud') OR (COALESCE((SELECT inference_egress FROM projects WHERE id = NEW.project_id), '') = 'cloud_allowed' AND NOT (COALESCE((SELECT channel_connector_egress FROM projects WHERE id = NEW.project_id), '') = 'none'))) AND (NOT ((COALESCE((SELECT trust_zone FROM principals WHERE principal_id = NEW.principal_id), '') = 'external_cloud' AND COALESCE(NEW.editor_mode, '') = 'workspace_worktree')) AND NOT ((COALESCE((SELECT pc.transport FROM principals p JOIN peer_connectors pc ON pc.connector_id = p.connector_id WHERE p.principal_id = NEW.principal_id), '') = 'official_harness_acp' AND COALESCE(NEW.editor_mode, '') = 'workspace_worktree')))))
BEGIN
  SELECT RAISE(ABORT, 'space_member violates active membership, 2-axis egress policy, or workspace_worktree isolation');
END;

CREATE TRIGGER space_member_guard_upd
BEFORE UPDATE ON space_members
WHEN NOT (EXISTS (SELECT 1 FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.principal_id AND role IN ('owner','admin','member','reviewer','viewer')) AND ((NOT (COALESCE((SELECT trust_zone FROM principals WHERE principal_id = NEW.principal_id), '') = 'external_cloud') OR (COALESCE((SELECT inference_egress FROM projects WHERE id = NEW.project_id), '') = 'cloud_allowed' AND NOT (COALESCE((SELECT channel_connector_egress FROM projects WHERE id = NEW.project_id), '') = 'none'))) AND (NOT ((COALESCE((SELECT trust_zone FROM principals WHERE principal_id = NEW.principal_id), '') = 'external_cloud' AND COALESCE(NEW.editor_mode, '') = 'workspace_worktree')) AND NOT ((COALESCE((SELECT pc.transport FROM principals p JOIN peer_connectors pc ON pc.connector_id = p.connector_id WHERE p.principal_id = NEW.principal_id), '') = 'official_harness_acp' AND COALESCE(NEW.editor_mode, '') = 'workspace_worktree')))))
BEGIN
  SELECT RAISE(ABORT, 'space_member violates active membership, 2-axis egress policy, or workspace_worktree isolation');
END;

CREATE TRIGGER revoke_cascades_space_members
AFTER UPDATE OF role ON project_members
WHEN NEW.role = 'revoked'
BEGIN
  DELETE FROM space_members WHERE project_id = NEW.project_id AND principal_id = NEW.principal_id;
END;

CREATE TRIGGER external_effects_consume_approval
AFTER INSERT ON external_effects
WHEN (NEW.approval_id IS NOT NULL AND NEW.approval_id != '')
  OR (NEW.run_id IS NOT NULL AND NEW.run_id != NEW.run_id_audit)
  OR (NEW.target_kind IN ('channel_reply','channel_forward','voice_send','scm_issue','scm_push','scm_pr','peer_dispatch','connector_write','webhook_send')
      AND EXISTS (SELECT 1 FROM runs r WHERE r.run_id IN (NEW.run_id, NEW.run_id_audit) AND r.taint_class = 'external'))
BEGIN
  SELECT CASE
    WHEN NEW.run_id IS NOT NULL AND NEW.run_id != NEW.run_id_audit
    THEN RAISE(ABORT, 'external_effects.run_id must match run_id_audit')
    WHEN NEW.approval_id IS NULL OR NEW.approval_id = ''
    THEN RAISE(ABORT, 'external_effects from external-tainted run requires explicit approval_id')
    WHEN NOT EXISTS (
      SELECT 1 FROM approvals a
       WHERE a.approval_id = NEW.approval_id
         AND a.project_id = NEW.project_id
         AND a.status = 'approved'
         AND a.consumed_by_effect_id IS NULL
         AND a.hard_expires_at > unixepoch()
         AND ((a.run_id IS NULL AND a.run_id_audit IN ('manual','delegated','')) OR (a.run_id = NEW.run_id AND a.run_id_audit = NEW.run_id))
         AND a.canonical_args_hash != ''
         AND a.canonical_args_hash = NEW.canonical_req_sha256
    )
    THEN RAISE(ABORT, 'external_effects.approval_id requires valid, unexpired, matching-hash/run unconsumed approval')
  END;
  UPDATE approvals
     SET consumed_by_effect_id = NEW.effect_id
   WHERE approval_id = NEW.approval_id AND consumed_by_effect_id IS NULL;
END;

CREATE TRIGGER project_egress_downgrade_evicts_external
AFTER UPDATE OF inference_egress, channel_connector_egress ON projects
WHEN NOT (COALESCE(NEW.inference_egress, '') = 'cloud_allowed' AND NOT (COALESCE(NEW.channel_connector_egress, '') = 'none'))
BEGIN
  DELETE FROM space_members
   WHERE project_id = NEW.id
     AND principal_id IN (SELECT principal_id FROM principals WHERE trust_zone = 'external_cloud');
  UPDATE external_effects
     SET status = 'canceled_before_dispatch', durable_payload_json = NULL
   WHERE project_id = NEW.id AND target_kind = 'peer_dispatch' AND status = 'prepared';
END;

CREATE TRIGGER consent_revocation_cancels_prepared_peer_dispatch
AFTER UPDATE OF consent_external_ai ON space_members
WHEN OLD.consent_external_ai = 1 AND NEW.consent_external_ai = 0
BEGIN
  UPDATE external_effects
     SET status = 'canceled_before_dispatch', durable_payload_json = NULL
   WHERE project_id = NEW.project_id AND session_id_audit = NEW.session_id
     AND target_kind = 'peer_dispatch' AND status = 'prepared';
END;
-- END LEAN-GENERATED SSOT TRIGGERS
