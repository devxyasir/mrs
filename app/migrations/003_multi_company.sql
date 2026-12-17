-- MRS multi-company upgrade for a single-company MySQL database
-- (001 + 002 era). The app applies the same steps idempotently on
-- boot (Mrs\Domain\SchemaUpgrade via AppFactory), so running this by
-- hand is optional; it is here for operators who prefer to migrate
-- explicitly. Run once only -- the ADD COLUMN / ADD INDEX statements
-- error if the upgrade already happened.
--   mysql mrs < app/migrations/003_multi_company.sql
--
-- What it does, with no data loss:
--   * company becomes a normal auto-increment table with public_id,
--     created_at and archived_at. Company 1 gets the legacy fixed
--     public_id 000...01, because its encrypted fields are AAD-bound
--     to that value; any other pre-existing row gets a random one.
--   * labour gains company_id; existing labour is assigned to
--     company 1 when that row exists. With no company row, labour
--     stays unassigned (NULL) and the app requires choosing a
--     company on the next edit.
--   * Company documents already store files.owner_id = 1, which is
--     company 1's real internal id, so they need no change.
-- Note: a database whose company table still has the dev-fixture
-- column name owner_enc must rename it first (the boot upgrade does
-- this automatically):
--   ALTER TABLE company RENAME COLUMN owner_enc TO owner_name_enc;

ALTER TABLE company
  ADD COLUMN public_id BINARY(16) NULL AFTER id,
  ADD COLUMN created_at DATETIME NULL,
  ADD COLUMN archived_at DATETIME NULL;

UPDATE company
  SET public_id = UNHEX('00000000000000000000000000000001')
  WHERE id = 1 AND public_id IS NULL;
UPDATE company
  SET public_id = UNHEX(MD5(CONCAT(id, ':', RAND(), ':', NOW(6))))
  WHERE public_id IS NULL;
UPDATE company SET created_at = updated_at WHERE created_at IS NULL;

ALTER TABLE company
  MODIFY id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  MODIFY public_id BINARY(16) NOT NULL,
  MODIFY created_at DATETIME NOT NULL,
  ADD UNIQUE INDEX idx_company_public_id (public_id),
  ADD INDEX (archived_at);

ALTER TABLE labour
  ADD COLUMN company_id BIGINT UNSIGNED NULL,
  ADD INDEX idx_labour_company (company_id, deleted_at);

UPDATE labour
  SET company_id = 1
  WHERE company_id IS NULL
    AND EXISTS (SELECT 1 FROM company WHERE id = 1);
