-- Live word-by-word search prefix tokens (also auto-applied on
-- boot by SchemaUpgrade; backfilled lazily by LabourService).
CREATE TABLE IF NOT EXISTS labour_search_tokens (
  labour_id BIGINT UNSIGNED NOT NULL,
  token_idx BINARY(32) NOT NULL,
  PRIMARY KEY (labour_id, token_idx),
  INDEX idx_search_token (token_idx)
) ENGINE=InnoDB;
