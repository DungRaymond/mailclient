'use strict';

const { neon } = require('@neondatabase/serverless');

const DB_URL = process.env.DATABASE_URL || process.env.POSTGRES_URL || '';
const sql = DB_URL ? neon(DB_URL) : null;
const MAX_DB_BODY_BYTES = 1_500_000;

let schemaPromise = null;

function isEnabled() {
  return Boolean(sql);
}

async function ensureSchema() {
  if (!sql) return false;
  if (!schemaPromise) {
    schemaPromise = (async () => {
      await sql.query(`
        CREATE TABLE IF NOT EXISTS mail_folders (
          account_id TEXT NOT NULL,
          path TEXT NOT NULL,
          position INTEGER NOT NULL DEFAULT 0,
          uid_validity TEXT,
          total INTEGER NOT NULL DEFAULT 0,
          oldest_synced_uid BIGINT,
          fully_synced BOOLEAN NOT NULL DEFAULT FALSE,
          synced_at TIMESTAMPTZ,
          PRIMARY KEY (account_id, path)
        )
      `);
      await sql.query(`
        CREATE TABLE IF NOT EXISTS mail_messages (
          id BIGSERIAL,
          account_id TEXT NOT NULL,
          folder TEXT NOT NULL,
          uid_validity TEXT NOT NULL,
          uid BIGINT NOT NULL,
          seen BOOLEAN NOT NULL DEFAULT FALSE,
          from_addr TEXT NOT NULL DEFAULT '',
          to_addr TEXT NOT NULL DEFAULT '',
          subject TEXT NOT NULL DEFAULT '',
          sent_at TIMESTAMPTZ,
          body_cached BOOLEAN NOT NULL DEFAULT FALSE,
          body_attempted BOOLEAN NOT NULL DEFAULT FALSE,
          html TEXT,
          text_body TEXT,
          attachments JSONB NOT NULL DEFAULT '[]'::jsonb,
          updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          PRIMARY KEY (account_id, folder, uid_validity, uid)
        )
      `);
      await sql.query(`
        ALTER TABLE mail_messages
        ADD COLUMN IF NOT EXISTS body_attempted BOOLEAN NOT NULL DEFAULT FALSE
      `);
      await sql.query(`
        ALTER TABLE mail_messages
        ADD COLUMN IF NOT EXISTS id BIGSERIAL
      `);
      await sql.query(`
        CREATE UNIQUE INDEX IF NOT EXISTS idx_mail_messages_id
        ON mail_messages (id)
      `);
      await sql.query(`
        CREATE INDEX IF NOT EXISTS idx_mail_messages_folder_uid
        ON mail_messages (account_id, folder, uid_validity, uid DESC)
      `);
      await sql.query(`
        CREATE INDEX IF NOT EXISTS idx_mail_messages_folder_sent_at
        ON mail_messages (account_id, folder, uid_validity, sent_at DESC)
      `);
      await sql.query(`
        CREATE INDEX IF NOT EXISTS idx_mail_messages_uncached
        ON mail_messages (account_id, folder, uid_validity, uid DESC)
        WHERE body_cached = FALSE AND body_attempted = FALSE
      `);
      return true;
    })().catch(error => {
      schemaPromise = null;
      throw error;
    });
  }
  return schemaPromise;
}

function escapeLike(value) {
  return String(value).replace(/[\\%_]/g, ch => `\\${ch}`);
}

async function getFolders(accountId) {
  if (!sql || !accountId) return [];
  await ensureSchema();
  const rows = await sql.query(
    'SELECT path FROM mail_folders WHERE account_id = $1 ORDER BY position ASC, path ASC',
    [accountId],
  );
  return rows.map(row => row.path);
}

async function replaceFolders(accountId, paths) {
  if (!sql || !accountId) return;
  await ensureSchema();
  if (!paths.length) {
    await sql.query('DELETE FROM mail_folders WHERE account_id = $1', [accountId]);
    await sql.query('DELETE FROM mail_messages WHERE account_id = $1', [accountId]);
    return;
  }
  const positions = paths.map((_, idx) => idx);
  await sql.query(
    `INSERT INTO mail_folders (account_id, path, position)
     SELECT $1, p, pos FROM UNNEST($2::text[], $3::int[]) AS t(p, pos)
     ON CONFLICT (account_id, path) DO UPDATE SET position = EXCLUDED.position`,
    [accountId, paths, positions],
  );
  await sql.query(
    'DELETE FROM mail_folders WHERE account_id = $1 AND NOT (path = ANY($2::text[]))',
    [accountId, paths],
  );
  await sql.query(
    'DELETE FROM mail_messages WHERE account_id = $1 AND NOT (folder = ANY($2::text[]))',
    [accountId, paths],
  );
}

async function getFolderMeta(accountId, folder) {
  if (!sql || !accountId || !folder) return null;
  await ensureSchema();
  const rows = await sql.query(
    `SELECT uid_validity, total, oldest_synced_uid, fully_synced, synced_at
     FROM mail_folders WHERE account_id = $1 AND path = $2`,
    [accountId, folder],
  );
  if (!rows.length) return null;
  const row = rows[0];
  return {
    uidValidity: row.uid_validity || null,
    total: Number(row.total) || 0,
    oldestSyncedUid: row.oldest_synced_uid != null ? Number(row.oldest_synced_uid) : null,
    fullySynced: Boolean(row.fully_synced),
    syncedAt: row.synced_at ? new Date(row.synced_at).toISOString() : null,
  };
}

async function updateFolderMeta(accountId, folder, { uidValidity, total, oldestSyncedUid, fullySynced, syncedAt }) {
  if (!sql || !accountId || !folder) return;
  await ensureSchema();
  await sql.query(
    `INSERT INTO mail_folders (account_id, path, uid_validity, total, oldest_synced_uid, fully_synced, synced_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7)
     ON CONFLICT (account_id, path) DO UPDATE SET
       uid_validity = EXCLUDED.uid_validity,
       total = EXCLUDED.total,
       oldest_synced_uid = EXCLUDED.oldest_synced_uid,
       fully_synced = EXCLUDED.fully_synced,
       synced_at = EXCLUDED.synced_at`,
    [
      accountId,
      folder,
      uidValidity ?? null,
      Number(total) || 0,
      oldestSyncedUid != null ? oldestSyncedUid : null,
      Boolean(fullySynced),
      syncedAt instanceof Date ? syncedAt.toISOString() : (syncedAt || new Date().toISOString()),
    ],
  );
}

async function incrementFolderTotal(accountId, folder, delta = 1) {
  if (!sql || !accountId || !folder) return;
  await ensureSchema();
  await sql.query(
    `UPDATE mail_folders
     SET total = GREATEST(0, total + $3)
     WHERE account_id = $1 AND path = $2`,
    [accountId, folder, delta],
  );
}

async function clearFolderMessages(accountId, folder, keepUidValidity = null) {
  if (!sql || !accountId || !folder) return;
  await ensureSchema();
  if (keepUidValidity) {
    await sql.query(
      'DELETE FROM mail_messages WHERE account_id = $1 AND folder = $2 AND uid_validity <> $3',
      [accountId, folder, keepUidValidity],
    );
  } else {
    await sql.query(
      'DELETE FROM mail_messages WHERE account_id = $1 AND folder = $2',
      [accountId, folder],
    );
  }
}

async function getMaxUid(accountId, folder, uidValidity) {
  if (!sql || !accountId || !folder || !uidValidity) return 0;
  await ensureSchema();
  const rows = await sql.query(
    `SELECT COALESCE(MAX(uid), 0) AS max_uid
     FROM mail_messages WHERE account_id = $1 AND folder = $2 AND uid_validity = $3`,
    [accountId, folder, uidValidity],
  );
  return Number(rows[0]?.max_uid) || 0;
}

async function upsertEnvelopes(accountId, folder, uidValidity, items) {
  if (!sql || !accountId || !folder || !uidValidity || !items?.length) return;
  await ensureSchema();
  const uids = [];
  const seens = [];
  const froms = [];
  const tos = [];
  const subjects = [];
  const sentAts = [];
  for (const item of items) {
    if (!Number.isSafeInteger(item?.uid)) continue;
    uids.push(item.uid);
    seens.push(Boolean(item.seen));
    froms.push(String(item.from || ''));
    tos.push(String(item.to || ''));
    subjects.push(String(item.subject || ''));
    const d = item.date ? new Date(item.date) : null;
    sentAts.push(d && Number.isFinite(d.getTime()) ? d.toISOString() : null);
  }
  if (!uids.length) return;
  await sql.query(
    `INSERT INTO mail_messages (account_id, folder, uid_validity, uid, seen, from_addr, to_addr, subject, sent_at, updated_at)
     SELECT $1, $2, $3, u, s, f, t, sub, sa, NOW()
     FROM UNNEST($4::bigint[], $5::boolean[], $6::text[], $7::text[], $8::text[], $9::timestamptz[])
       AS v(u, s, f, t, sub, sa)
     ON CONFLICT (account_id, folder, uid_validity, uid) DO UPDATE SET
       seen = EXCLUDED.seen,
       from_addr = EXCLUDED.from_addr,
       to_addr = EXCLUDED.to_addr,
       subject = EXCLUDED.subject,
       sent_at = EXCLUDED.sent_at,
       updated_at = NOW()`,
    [accountId, folder, uidValidity, uids, seens, froms, tos, subjects, sentAts],
  );
}

async function reconcileRecentWindow(accountId, folder, uidValidity, windowItems, coversFromStart = false) {
  if (!sql || !accountId || !folder || !uidValidity || !windowItems?.length) return false;
  await ensureSchema();
  const uids = [];
  const seens = [];
  let minUid = Infinity;
  for (const item of windowItems) {
    if (!Number.isSafeInteger(item?.uid)) continue;
    uids.push(item.uid);
    seens.push(Boolean(item.seen));
    if (item.uid < minUid) minUid = item.uid;
  }
  if (!uids.length) return false;
  if (coversFromStart) minUid = 1;
  const deleted = await sql.query(
    `DELETE FROM mail_messages
     WHERE account_id = $1 AND folder = $2 AND uid_validity = $3
       AND uid >= $4 AND NOT (uid = ANY($5::bigint[]))
     RETURNING uid`,
    [accountId, folder, uidValidity, minUid, uids],
  );
  const updated = await sql.query(
    `UPDATE mail_messages AS m
     SET seen = v.s, updated_at = NOW()
     FROM UNNEST($4::bigint[], $5::boolean[]) AS v(u, s)
     WHERE m.account_id = $1 AND m.folder = $2 AND m.uid_validity = $3
       AND m.uid = v.u AND m.seen IS DISTINCT FROM v.s
     RETURNING m.uid`,
    [accountId, folder, uidValidity, uids, seens],
  );
  return deleted.length > 0 || updated.length > 0;
}

async function queryList(accountId, folder, { uidValidity, pageSize, before, dateFrom, dateTo, account, subject }) {
  if (!sql || !accountId || !folder || !uidValidity) return null;
  await ensureSchema();
  const baseWhere = ['account_id = $1', 'folder = $2', 'uid_validity = $3'];
  const baseParams = [accountId, folder, uidValidity];

  if (dateFrom) {
    baseParams.push(dateFrom.toISOString());
    baseWhere.push(`sent_at >= $${baseParams.length}`);
  }
  if (dateTo && dateTo.toISOString().slice(0, 10) !== '9999-12-31') {
    baseParams.push(new Date(dateTo.getTime() + 86_400_000).toISOString());
    baseWhere.push(`sent_at < $${baseParams.length}`);
  }
  if (account) {
    baseParams.push(`%${escapeLike(account)}%`);
    const p = `$${baseParams.length}`;
    baseWhere.push(`(from_addr ILIKE ${p} ESCAPE '\\' OR to_addr ILIKE ${p} ESCAPE '\\')`);
  }
  if (subject) {
    baseParams.push(`%${escapeLike(subject)}%`);
    baseWhere.push(`subject ILIKE $${baseParams.length} ESCAPE '\\'`);
  }

  const hasFilter = Boolean(dateFrom || dateTo || account || subject);
  const listWhere = [...baseWhere];
  const listParams = [...baseParams];
  if (before !== null && before !== undefined) {
    listParams.push(before);
    listWhere.push(`uid < $${listParams.length}`);
  }
  listParams.push(pageSize + 1);

  const rows = await sql.query(
    `SELECT id, uid, seen, from_addr, to_addr, subject, sent_at
     FROM mail_messages
     WHERE ${listWhere.join(' AND ')}
     ORDER BY uid DESC
     LIMIT $${listParams.length}`,
    listParams,
  );

  const hasMoreInDb = rows.length > pageSize;
  const pageRows = hasMoreInDb ? rows.slice(0, pageSize) : rows;
  const items = pageRows.map(row => ({
    ...(row.id != null ? { id: Number(row.id) } : {}),
    uid: Number(row.uid),
    seen: Boolean(row.seen),
    from: row.from_addr || '',
    to: row.to_addr || '',
    subject: row.subject || '(không có tiêu đề)',
    date: row.sent_at ? new Date(row.sent_at).toISOString() : null,
  }));

  let total = null;
  if (hasFilter) {
    const countRows = await sql.query(
      `SELECT COUNT(*)::int AS total FROM mail_messages WHERE ${baseWhere.join(' AND ')}`,
      baseParams,
    );
    total = Number(countRows[0]?.total) || 0;
  }

  const nextBefore = hasMoreInDb && items.length ? items[items.length - 1].uid : null;
  return { total, uidValidity, nextBefore, items, hasMoreInDb };
}

async function getMessageBody(accountId, folder, uidValidity, uid) {
  if (!sql || !accountId || !folder || !uidValidity || !uid) return null;
  await ensureSchema();
  const rows = await sql.query(
    `SELECT seen, from_addr, to_addr, subject, sent_at, html, text_body, attachments
     FROM mail_messages
     WHERE account_id = $1 AND folder = $2 AND uid_validity = $3 AND uid = $4 AND body_cached = TRUE`,
    [accountId, folder, uidValidity, uid],
  );
  if (!rows.length) return null;
  const row = rows[0];
  return {
    seen: Boolean(row.seen),
    message: {
      from: row.from_addr || '',
      to: row.to_addr || '',
      subject: row.subject || '',
      date: row.sent_at ? new Date(row.sent_at).toISOString() : null,
      html: row.html ?? null,
      text: row.text_body || '',
      attachments: Array.isArray(row.attachments) ? row.attachments : [],
    },
  };
}

async function getMessageById(accountId, id) {
  if (!sql || !accountId || !id) return null;
  await ensureSchema();
  const rows = await sql.query(
    `SELECT id, folder, uid_validity, uid, seen, from_addr, to_addr, subject, sent_at,
            body_cached, html, text_body, attachments
     FROM mail_messages
     WHERE id = $1 AND account_id = $2`,
    [id, accountId],
  );
  if (!rows.length) return null;
  const row = rows[0];
  const bodyCached = Boolean(row.body_cached);
  return {
    id: Number(row.id),
    folder: row.folder,
    uidValidity: row.uid_validity,
    uid: Number(row.uid),
    seen: Boolean(row.seen),
    bodyCached,
    message: bodyCached ? {
      from: row.from_addr || '',
      to: row.to_addr || '',
      subject: row.subject || '',
      date: row.sent_at ? new Date(row.sent_at).toISOString() : null,
      html: row.html ?? null,
      text: row.text_body || '',
      attachments: Array.isArray(row.attachments) ? row.attachments : [],
    } : null,
  };
}

async function saveMessageBody(accountId, folder, uidValidity, uid, message, { seen = false } = {}) {
  if (!sql || !accountId || !folder || !uidValidity || !uid || !message) return false;
  const rawText = String(message.text || '');
  const size = (message.html?.length || 0) + rawText.length;
  const htmlToSave = size > MAX_DB_BODY_BYTES ? null : (message.html ?? null);
  const textToSave = size > MAX_DB_BODY_BYTES ? rawText.slice(0, MAX_DB_BODY_BYTES) : rawText;
  await ensureSchema();
  const sentAt = message.date ? new Date(message.date) : null;
  await sql.query(
    `INSERT INTO mail_messages (
       account_id, folder, uid_validity, uid, seen,
       from_addr, to_addr, subject, sent_at,
       body_cached, body_attempted, html, text_body, attachments, updated_at
     ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, TRUE, TRUE, $10, $11, $12::jsonb, NOW())
     ON CONFLICT (account_id, folder, uid_validity, uid) DO UPDATE SET
       seen = mail_messages.seen OR EXCLUDED.seen,
       from_addr = EXCLUDED.from_addr,
       to_addr = EXCLUDED.to_addr,
       subject = EXCLUDED.subject,
       sent_at = EXCLUDED.sent_at,
       body_cached = TRUE,
       body_attempted = TRUE,
       html = EXCLUDED.html,
       text_body = EXCLUDED.text_body,
       attachments = EXCLUDED.attachments,
       updated_at = NOW()`,
    [
      accountId,
      folder,
      uidValidity,
      uid,
      Boolean(seen),
      String(message.from || ''),
      String(message.to || ''),
      String(message.subject || ''),
      sentAt && Number.isFinite(sentAt.getTime()) ? sentAt.toISOString() : null,
      htmlToSave,
      textToSave,
      JSON.stringify(Array.isArray(message.attachments) ? message.attachments : []),
    ],
  );
  return true;
}

async function markSeen(accountId, folder, uidValidity, uid) {
  if (!sql || !accountId || !folder || !uidValidity || !uid) return;
  await ensureSchema();
  await sql.query(
    `UPDATE mail_messages SET seen = TRUE, updated_at = NOW()
     WHERE account_id = $1 AND folder = $2 AND uid_validity = $3 AND uid = $4`,
    [accountId, folder, uidValidity, uid],
  );
}

async function deleteMessage(accountId, folder, uidValidity, uid) {
  if (!sql || !accountId || !folder || !uidValidity || !uid) return;
  await ensureSchema();
  const rows = await sql.query(
    `DELETE FROM mail_messages
     WHERE account_id = $1 AND folder = $2 AND uid_validity = $3 AND uid = $4
     RETURNING uid`,
    [accountId, folder, uidValidity, uid],
  );
  if (rows.length) {
    await incrementFolderTotal(accountId, folder, -1);
  }
}

async function getUncachedBodyUids(accountId, folder, uidValidity, limit = 8) {
  if (!sql || !accountId || !folder || !uidValidity) return [];
  await ensureSchema();
  const rows = await sql.query(
    `SELECT uid FROM mail_messages
     WHERE account_id = $1 AND folder = $2 AND uid_validity = $3
       AND body_cached = FALSE AND body_attempted = FALSE
     ORDER BY uid DESC
     LIMIT $4`,
    [accountId, folder, uidValidity, limit],
  );
  return rows.map(row => Number(row.uid));
}

async function countUncachedBodies(accountId, folder, uidValidity) {
  if (!sql || !accountId || !folder || !uidValidity) return 0;
  await ensureSchema();
  const rows = await sql.query(
    `SELECT COUNT(*)::int AS total FROM mail_messages
     WHERE account_id = $1 AND folder = $2 AND uid_validity = $3
       AND body_cached = FALSE AND body_attempted = FALSE`,
    [accountId, folder, uidValidity],
  );
  return Number(rows[0]?.total) || 0;
}

async function markBodiesAttempted(accountId, folder, uidValidity, uids) {
  if (!sql || !accountId || !folder || !uidValidity || !uids?.length) return;
  await ensureSchema();
  await sql.query(
    `UPDATE mail_messages SET body_attempted = TRUE, updated_at = NOW()
     WHERE account_id = $1 AND folder = $2 AND uid_validity = $3
       AND uid = ANY($4::bigint[])`,
    [accountId, folder, uidValidity, uids],
  );
}

async function resetUncachedBodyAttempts(accountId, folder, uidValidity) {
  if (!sql || !accountId || !folder || !uidValidity) return;
  await ensureSchema();
  await sql.query(
    `UPDATE mail_messages SET body_attempted = FALSE, updated_at = NOW()
     WHERE account_id = $1 AND folder = $2 AND uid_validity = $3
       AND body_cached = FALSE AND body_attempted = TRUE`,
    [accountId, folder, uidValidity],
  );
  await sql.query(
    `UPDATE mail_messages SET body_cached = FALSE, body_attempted = FALSE, updated_at = NOW()
     WHERE account_id = $1 AND folder = $2 AND uid_validity = $3
       AND body_cached = TRUE AND html LIKE '%class="img-placeholder"%' AND html NOT LIKE '%data-img-ref=%'`,
    [accountId, folder, uidValidity],
  );
}

module.exports = {
  isEnabled,
  ensureSchema,
  getFolders,
  replaceFolders,
  getFolderMeta,
  updateFolderMeta,
  incrementFolderTotal,
  clearFolderMessages,
  getMaxUid,
  upsertEnvelopes,
  reconcileRecentWindow,
  queryList,
  getMessageBody,
  getMessageById,
  saveMessageBody,
  getUncachedBodyUids,
  countUncachedBodies,
  markBodiesAttempted,
  resetUncachedBodyAttempts,
  markSeen,
  deleteMessage,
};
