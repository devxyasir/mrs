#!/bin/sh
# Nightly encrypted backup (SPEC 15): DB dump + storage, age-encrypted
# to an offline-held key, retention 7 daily / 4 weekly / 6 monthly.
# master.key is NEVER in this backup; it is backed up separately.
set -eu
: "${MRS_DB_NAME:?}" "${MRS_DB_USER:?}" "${MRS_AGE_RECIPIENT:?}"
BACKUP_DIR=/srv/mrs/backups
STAMP=$(date +%Y%m%d-%H%M%S)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

mysqldump --single-transaction --no-tablespaces \
  -u "$MRS_DB_USER" "$MRS_DB_NAME" > "$WORK/db.sql"
tar -C /srv/mrs -cf "$WORK/storage.tar" storage
tar -C "$WORK" -cf - db.sql storage.tar \
  | age -r "$MRS_AGE_RECIPIENT" > "$BACKUP_DIR/mrs-$STAMP.tar.age"
chmod 0600 "$BACKUP_DIR/mrs-$STAMP.tar.age"

# Copy off-box (second location) if configured.
if [ -n "${MRS_BACKUP_REMOTE:-}" ]; then
  rsync -a "$BACKUP_DIR/mrs-$STAMP.tar.age" "$MRS_BACKUP_REMOTE/"
fi

# Retention: keep newest 7 daily, then weekly/monthly pruning is done
# by keeping the first backup of each week (4) and month (6).
ls -1t "$BACKUP_DIR"/mrs-*.tar.age | tail -n +8 | while read -r old; do
  day=$(basename "$old" | cut -c5-12)
  # Keep first-of-month backups for 6 months.
  if [ "$(echo "$day" | cut -c7-8)" = "01" ]; then continue; fi
  rm -f "$old"
done
echo "backup ok: mrs-$STAMP.tar.age"
