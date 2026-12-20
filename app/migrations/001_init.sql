-- MRS v1 initial schema (SPEC section 6).
-- Documented additions resolving OPEN-DECISIONS gaps:
--   users.status 'pending' + totp_last_step (enrolment + TOTP replay, #3)
--   sessions.elevated_until (re-auth elevation, #2)
--   labour.country_idx / site_idx (exact list filters, #4)
--   payments INDEX (paid_on, status) (dashboard month total, #13)
--   audit_chain_head (chain concurrency lock, #6)
--   auth_throttle (IP+username login rate limit, SPEC 9)
--   enrolment_tokens (one-time user enrolment, #3)
-- Run as mrs_migrate only. The app account mrs_app gets DML only, and
-- INSERT+SELECT only on audit_log (SPEC 6).
-- Multi-company: company is a normal auto-increment table with a
-- public_id (archived_at hides retired companies) and every labour
-- row carries company_id. Upgrading a single-company database is
-- app/migrations/003_multi_company.sql, which the app also applies
-- idempotently on boot (SchemaUpgrade).

CREATE TABLE users (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  public_id BINARY(16) NOT NULL UNIQUE,
  username VARCHAR(40) NOT NULL UNIQUE,
  pw_hash VARCHAR(255) NOT NULL,
  totp_secret_enc VARBINARY(128) NOT NULL,
  recovery_hashes_enc VARBINARY(1024) NOT NULL,
  role ENUM('admin','manager','accountant','viewer') NOT NULL,
  status ENUM('pending','active','disabled') NOT NULL DEFAULT 'pending',
  failed_attempts TINYINT UNSIGNED NOT NULL DEFAULT 0,
  locked_until DATETIME NULL,
  totp_last_step BIGINT NOT NULL DEFAULT 0,
  key_version SMALLINT UNSIGNED NOT NULL DEFAULT 1,
  created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL
) ENGINE=InnoDB;

CREATE TABLE sessions (
  token_hash BINARY(32) PRIMARY KEY,
  user_id BIGINT UNSIGNED NOT NULL,
  csrf_hash BINARY(32) NOT NULL,
  created_at DATETIME NOT NULL, last_seen DATETIME NOT NULL, expires_at DATETIME NOT NULL,
  elevated_until DATETIME NULL,
  ua_hash BINARY(32) NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id),
  INDEX (user_id)
) ENGINE=InnoDB;

CREATE TABLE ws_tickets (
  ticket_id BINARY(16) PRIMARY KEY,
  ticket_hash BINARY(32) NOT NULL,
  session_hash BINARY(32) NOT NULL,
  expires_at DATETIME NOT NULL,
  used TINYINT(1) NOT NULL DEFAULT 0,
  INDEX (session_hash)
) ENGINE=InnoDB;

CREATE TABLE enrolment_tokens (
  token_hash BINARY(32) PRIMARY KEY,
  user_id BIGINT UNSIGNED NOT NULL,
  expires_at DATETIME NOT NULL,
  used TINYINT(1) NOT NULL DEFAULT 0,
  FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE auth_throttle (
  throttle_key BINARY(32) PRIMARY KEY,
  failures INT UNSIGNED NOT NULL DEFAULT 0,
  window_start DATETIME NOT NULL,
  locked_until DATETIME NULL
) ENGINE=InnoDB;

CREATE TABLE labour (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  public_id BINARY(16) NOT NULL UNIQUE,
  company_id BIGINT UNSIGNED NULL,
  full_name_enc VARBINARY(512) NOT NULL,
  name_full_idx BINARY(32) NOT NULL,
  country_enc VARBINARY(128) NOT NULL,
  country_idx BINARY(32) NOT NULL,
  passport_enc VARBINARY(128) NOT NULL,
  passport_idx BINARY(32) NOT NULL UNIQUE,
  eid_enc VARBINARY(128) NULL,
  eid_idx BINARY(32) NULL UNIQUE,
  site_enc VARBINARY(512) NOT NULL,
  site_idx BINARY(32) NOT NULL,
  contact1_enc VARBINARY(128) NULL,
  contact1_idx BINARY(32) NULL,
  contact2_enc VARBINARY(128) NULL,
  contact2_idx BINARY(32) NULL,
  key_version SMALLINT UNSIGNED NOT NULL,
  created_by BIGINT UNSIGNED NOT NULL,
  created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL,
  deleted_at DATETIME NULL,
  INDEX (name_full_idx),
  INDEX (country_idx),
  INDEX (site_idx),
  INDEX (contact1_idx),
  INDEX (contact2_idx),
  INDEX idx_labour_company (company_id, deleted_at),
  INDEX (deleted_at, created_at)
) ENGINE=InnoDB;

CREATE TABLE labour_name_tokens (
  labour_id BIGINT UNSIGNED NOT NULL,
  token_idx BINARY(32) NOT NULL,
  PRIMARY KEY (labour_id, token_idx),
  INDEX (token_idx),
  FOREIGN KEY (labour_id) REFERENCES labour(id)
) ENGINE=InnoDB;

CREATE TABLE labour_search_tokens (
  labour_id BIGINT UNSIGNED NOT NULL,
  token_idx BINARY(32) NOT NULL,
  PRIMARY KEY (labour_id, token_idx),
  INDEX idx_search_token (token_idx),
  FOREIGN KEY (labour_id) REFERENCES labour(id)
) ENGINE=InnoDB;

CREATE TABLE payments (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  public_id BINARY(16) NOT NULL UNIQUE,
  labour_id BIGINT UNSIGNED NOT NULL,
  amount_fils_enc VARBINARY(64) NOT NULL,
  description_enc VARBINARY(1024) NOT NULL,
  paid_on DATE NOT NULL,
  proof_file_id BIGINT UNSIGNED NULL,
  status ENUM('posted','voided') NOT NULL DEFAULT 'posted',
  void_reason_enc VARBINARY(1024) NULL,
  key_version SMALLINT UNSIGNED NOT NULL,
  created_by BIGINT UNSIGNED NOT NULL, created_at DATETIME NOT NULL,
  updated_at DATETIME NULL,
  deleted_at DATETIME NULL,
  FOREIGN KEY (labour_id) REFERENCES labour(id),
  INDEX (labour_id, paid_on),
  INDEX (paid_on, status)
) ENGINE=InnoDB;

CREATE TABLE company (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  public_id BINARY(16) NOT NULL UNIQUE,
  name_enc VARBINARY(512) NOT NULL,
  owner_name_enc VARBINARY(512) NOT NULL,
  extra_enc VARBINARY(4096) NULL,
  key_version SMALLINT UNSIGNED NOT NULL,
  created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL,
  archived_at DATETIME NULL,
  INDEX (archived_at)
) ENGINE=InnoDB;

CREATE TABLE files (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  public_id BINARY(16) NOT NULL UNIQUE,
  owner_type ENUM('labour','company','payment','staged') NOT NULL,
  owner_id BIGINT UNSIGNED NOT NULL,
  doc_type ENUM('passport','id','picture','payment_proof','ejari','trade_licence','other') NOT NULL,
  title_enc VARBINARY(512) NOT NULL,
  mime ENUM('application/pdf','image/jpeg','image/png','image/webp') NOT NULL,
  size_bytes INT UNSIGNED NOT NULL,
  rel_path VARCHAR(200) NOT NULL,
  wrapped_dek VARBINARY(128) NOT NULL,
  key_version SMALLINT UNSIGNED NOT NULL,
  expires_on DATE NULL,
  created_by BIGINT UNSIGNED NOT NULL, created_at DATETIME NOT NULL,
  deleted_at DATETIME NULL,
  INDEX (owner_type, owner_id, doc_type)
) ENGINE=InnoDB;

CREATE TABLE audit_log (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  ts DATETIME(3) NOT NULL,
  actor_id BIGINT UNSIGNED NULL,
  action VARCHAR(48) NOT NULL,
  entity_type VARCHAR(24) NULL, entity_public_id BINARY(16) NULL,
  ip_hash BINARY(32) NOT NULL, outcome ENUM('ok','denied','error') NOT NULL,
  prev_hash BINARY(32) NOT NULL, row_hash BINARY(32) NOT NULL,
  INDEX (ts),
  INDEX (actor_id, ts),
  INDEX (action, ts)
) ENGINE=InnoDB;

CREATE TABLE audit_chain_head (
  id TINYINT UNSIGNED PRIMARY KEY,
  last_hash BINARY(32) NOT NULL
) ENGINE=InnoDB;
INSERT INTO audit_chain_head (id, last_hash) VALUES (1, UNHEX(REPEAT('00', 32)));

CREATE TABLE app_settings (
  setting_key VARCHAR(64) PRIMARY KEY,
  setting_value TEXT NOT NULL,
  updated_at DATETIME NULL
) ENGINE=InnoDB;
