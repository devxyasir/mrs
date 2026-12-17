-- MRS v1.1 (2026-12-17): labour contact numbers + payment edit/delete.
-- For databases created from the v1 001 schema. Fresh installs run
-- 001 (already updated) then this file; the column adds below will
-- error on a fresh 001 -- the installer therefore runs 002 only when
-- upgrading (see Installer::migrationFiles). Run manually on upgrade:
--   mysql mrs < app/migrations/002_v11.sql
-- contact1 stays NULLable in DB for existing rows; the app requires it
-- on every new/edited labour record.
ALTER TABLE labour
  ADD COLUMN contact1_enc VARBINARY(128) NULL,
  ADD COLUMN contact1_idx BINARY(32) NULL,
  ADD COLUMN contact2_enc VARBINARY(128) NULL,
  ADD COLUMN contact2_idx BINARY(32) NULL,
  ADD INDEX (contact1_idx),
  ADD INDEX (contact2_idx);
ALTER TABLE payments
  ADD COLUMN updated_at DATETIME NULL,
  ADD COLUMN deleted_at DATETIME NULL;
