const express = require('express');
const path = require('path');
const { ImapFlow } = require('imapflow');
const { simpleParser } = require('mailparser');
const nodemailer = require('nodemailer');
const sanitizeHtml = require('./generated/sanitize-html.cjs');
const crypto = require('crypto');
const { pipeline } = require('stream/promises');
const db = require('./db');

const HOST = process.env.MAIL_HOST || 'mail.gaiacosmetics.vn';
const PORT = 3000;
const creds = process.env.EMAIL_ID && process.env.PRIVATE_EMAIL_PW
  ? { user: process.env.EMAIL_ID, pass: process.env.PRIVATE_EMAIL_PW } : null;
const cacheId = creds && crypto.createHash('sha256').update(JSON.stringify([HOST, creds.user])).digest('base64url');
const validPin = pin => typeof pin === 'string' && /^[0-9]{8,16}$/.test(pin);
const hashPin = pin => crypto.createHash('sha256').update(pin).digest();
const loginPin = process.env.EMAIL_LOGIN_PIN;
const PIN_HASH = validPin(loginPin) ? hashPin(loginPin) : null;
// Derive the same signing key on every worker without putting credentials in the cookie.
const sessionKey = creds && PIN_HASH ? crypto.scryptSync(
  JSON.stringify([creds.pass, loginPin]),
  JSON.stringify(['gaia-mail/session/v1', process.env.VERCEL_ENV || process.env.NODE_ENV || 'development', HOST, creds.user]),
  32,
) : null;
const sentCopyKey = creds ? crypto.scryptSync(
  creds.pass,
  JSON.stringify(['gaia-mail/sent-copy/v1', process.env.VERCEL_ENV || process.env.NODE_ENV || 'development', HOST, creds.user]),
  32,
) : null;
const imgTokenKey = sessionKey ? crypto.createHmac('sha256', sessionKey).update('gaia-mail/img-token/v1').digest() : null;
const IMG_TOKEN_TTL = 15 * 60 * 1000;
const MAX_INLINE_IMAGE_BYTES = 10 * 1024 * 1024;
const INLINE_IMAGE_CACHE_TTL = 2 * 60 * 1000;
const INLINE_IMAGE_CACHE_LIMIT = 5;
const SAFE_IMAGE_TYPES = new Set([
  'image/png',
  'image/jpeg',
  'image/jpg',
  'image/gif',
  'image/webp',
  'image/avif',
  'image/bmp',
  'image/x-icon',
  'image/vnd.microsoft.icon',
]);
const INLINE_DATA_IMAGE_RE = /^data:(image\/(?:png|jpeg|jpg|gif|webp|avif|bmp|x-icon|vnd\.microsoft\.icon));base64,([a-z0-9+/=\s]+)$/i;
const VALID_IMG_REF_RE = /^(?:part:[1-9]\d*(?:\.[1-9]\d*)*|inline:[0-9]{1,3})$/;
const HTML_IMG_REF_RE = /data-img-ref="((?:part:[1-9]\d*(?:\.[1-9]\d*)*|inline:[0-9]{1,3}))"/g;
const inlineImagesCache = new Map();
const inlineImagesInFlight = new Map();
const LOGIN_WINDOW = 15 * 60 * 1000;
const LOGIN_LIMIT = 5;
let imap = null;
let imapConnect = null;
let imapLastActivityAt = 0;
let imapActiveOps = 0;
const IMAP_ENDPOINTS = [
  { port: 143, secure: false, doSTARTTLS: true },
  { port: 993, secure: true },
];
let preferredImapPort = IMAP_ENDPOINTS[0].port;
const revokedSessions = new Map();
const SESSION_TTL = 8 * 60 * 60 * 1000;
const secureCookie = process.env.NODE_ENV === 'production' || process.env.VERCEL === '1';
const COOKIE = secureCookie ? '__Host-mail_session' : 'mail_session';
const cookieOptions = { httpOnly: true, sameSite: 'strict', secure: secureCookie, path: '/' };
let failedLogins = [];
const PAGE_SIZE = 30;
const IMAP_TIMEOUT = 20_000;
const IMAP_CONNECT_TIMEOUT = 10_000;
const IMAP_FALLBACK_DELAY = 1_500;
const IMAP_IDLE_PROBE_MS = 15_000;
const IMAP_PROBE_TIMEOUT = 2_500;
const RETRYABLE_IMAP_ERRORS = new Set([
  'EConnectionClosed',
  'NoConnection',
  'ECONNRESET',
  'EPIPE',
  'ECONNABORTED',
  'ETIMEOUT',
  'ETIMEDOUT',
]);
const MAILBOX_LOCK_TIMEOUT = 8_000;
const SAVE_SENT_INLINE_DEADLINE_MS = 6_000;
const SAVE_SENT_INLINE_BUDGET_MS = 3_500;
const SAVE_SENT_INLINE_RETRY_DELAY_MS = 800;
const MESSAGE_ID_HOST = String(HOST || 'localhost').toLowerCase().replace(/[^a-z0-9.-]/g, '') || 'localhost';
const MESSAGE_ID_PATTERN = /^<[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}@[a-z0-9.-]+>$/i;
const MAX_ATTACHMENT_BYTES = 3 * 1024 * 1024;
const MAX_ATTACHMENT_COUNT = 10;
const folderKey = folder => /^inbox$/i.test(folder) ? 'INBOX' : folder;
const MAX_UID = 0xffffffff;
const parseUid = value => {
  const uid = Number(value);
  return (typeof value === 'string' || typeof value === 'number') &&
    /^[0-9]+$/.test(String(value)) && uid > 0 && uid <= MAX_UID ? uid : null;
};
const parseDbId = value => {
  const id = Number(value);
  return (typeof value === 'string' || typeof value === 'number') &&
    /^[1-9][0-9]*$/.test(String(value)) && Number.isSafeInteger(id) && id > 0 ? id : null;
};

function matchesOrigin(origin, host, protocol) {
  if (!host) return false;
  try {
    const expected = new URL(`${protocol}://${host}`).origin;
    const source = new URL(origin);
    return source.origin === expected && source.pathname === '/' &&
      !source.username && !source.password && !source.search && !source.hash;
  } catch {
    return false;
  }
}

const app = express();

function signImgToken({ folder, uidValidity, uid, ref, expiresAt }) {
  if (!imgTokenKey || !cacheId || !folder || !uid || !ref) return null;
  const payload = Buffer.from(JSON.stringify({
    c: cacheId,
    f: folder,
    v: uidValidity || '',
    u: uid,
    r: ref,
    e: expiresAt,
  })).toString('base64url');
  const sig = crypto.createHmac('sha256', imgTokenKey).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifyImgToken(token) {
  if (!imgTokenKey || typeof token !== 'string') return null;
  const dot = token.indexOf('.');
  if (dot <= 0 || dot >= token.length - 1) return null;
  const payload = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  if (!/^[A-Za-z0-9_-]+$/.test(payload) || !/^[A-Za-z0-9_-]{43}$/.test(sig)) return null;
  const expected = crypto.createHmac('sha256', imgTokenKey).update(payload).digest('base64url');
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString());
    if (!data || data.c !== cacheId || !Number.isFinite(data.e) || data.e <= Date.now()) return null;
    const uid = parseUid(data.u);
    if (typeof data.f !== 'string' || !data.f || !uid || typeof data.r !== 'string' || !VALID_IMG_REF_RE.test(data.r)) {
      return null;
    }
    return {
      folder: folderKey(data.f),
      uidValidity: typeof data.v === 'string' ? data.v : '',
      uid,
      ref: data.r,
    };
  } catch {
    return null;
  }
}

function extractImgRefs(html) {
  if (typeof html !== 'string' || !html.includes('data-img-ref=')) return [];
  const refs = [];
  const seen = new Set();
  HTML_IMG_REF_RE.lastIndex = 0;
  let match;
  while ((match = HTML_IMG_REF_RE.exec(html)) !== null) {
    const ref = match[1];
    if (!seen.has(ref)) {
      seen.add(ref);
      refs.push(ref);
      if (refs.length >= 50) break;
    }
  }
  return refs;
}

function buildImgTokensForMessage(html, { folder, uidValidity, uid }) {
  const refs = extractImgRefs(html);
  if (!refs.length || !imgTokenKey) return null;
  const expiresAt = Date.now() + IMG_TOKEN_TTL;
  const imgTokens = {};
  for (const ref of refs) {
    const tok = signImgToken({ folder, uidValidity, uid, ref, expiresAt });
    if (tok) imgTokens[ref] = tok;
  }
  return Object.keys(imgTokens).length ? { imgTokens, imgTokensExp: expiresAt } : null;
}

function rememberInlineImages(key, map) {
  if (!key || !map || !map.size) return;
  inlineImagesCache.delete(key);
  inlineImagesCache.set(key, { map, expiresAt: Date.now() + INLINE_IMAGE_CACHE_TTL });
  while (inlineImagesCache.size > INLINE_IMAGE_CACHE_LIMIT) {
    inlineImagesCache.delete(inlineImagesCache.keys().next().value);
  }
}

function getCachedInlineImages(key) {
  if (!key) return null;
  const entry = inlineImagesCache.get(key);
  if (!entry) return null;
  if (entry.expiresAt <= Date.now()) {
    inlineImagesCache.delete(key);
    return null;
  }
  return entry.map;
}

async function loadInlineImagesForMessage({ folder, uidValidity, uid }) {
  const key = `${folder}\0${uidValidity || ''}\0${uid}`;
  const cached = getCachedInlineImages(key);
  if (cached) return cached;
  if (inlineImagesInFlight.has(key)) return inlineImagesInFlight.get(key);

  const promise = (async () => {
    const content = await withImap(async c => {
      const lock = await c.getMailboxLock(folder, { acquireTimeout: 15_000 });
      try {
        checkUidValidity(c.mailbox, uidValidity || undefined);
        const msg = await c.fetchOne(uid, {
          source: { start: 0, maxLength: messagePreviewBytes },
          size: true,
          envelope: true,
          bodyStructure: true,
        }, { uid: true });
        if (!msg) return null;
        return await readMessageContent(c, uid, msg);
      } finally {
        lock.release();
      }
    }, { retry: true });

    const map = new Map();
    if (content?.source) {
      const p = await simpleParser(content.source);
      if (p.html) {
        const collector = { nextIndex: 0, map, totalBytes: 0 };
        sanitizeHtml(p.html, buildMailHtmlOptions(content.cidMap, collector));
      }
    }
    if (map.size) rememberInlineImages(key, map);
    return map;
  })().finally(() => {
    inlineImagesInFlight.delete(key);
  });

  inlineImagesInFlight.set(key, promise);
  return promise;
}

// Mounted before the Origin/CSRF middleware so opaque-origin sandboxed
// <iframe srcdoc> documents can load CID/inline images with signed tokens.
app.get('/api/img', async (req, res) => {
  const verified = verifyImgToken(req.query.t);
  if (!verified) return res.status(403).end();
  const { folder, uidValidity, uid, ref } = verified;
  try {
    if (ref.startsWith('part:')) {
      const targetPart = ref.slice(5);
      await withImap(async c => {
        const lock = await c.getMailboxLock(folder, { acquireTimeout: 15_000 });
        try {
          checkUidValidity(c.mailbox, uidValidity || undefined);
          const msg = await c.fetchOne(uid, { bodyStructure: true }, { uid: true });
          if (!msg?.bodyStructure) {
            const err = new Error('Message not found');
            err.code = 'IMAGE_NOT_FOUND';
            throw err;
          }
          const inspected = inspectBodyStructure(msg.bodyStructure);
          const entry = inspected?.allParts.get(targetPart);
          if (!entry || !SAFE_IMAGE_TYPES.has(entry.type)) {
            const err = new Error('Image not found');
            err.code = 'IMAGE_NOT_FOUND';
            throw err;
          }
          if (entry.size != null && entry.size > MAX_INLINE_IMAGE_BYTES) {
            const err = new Error('Image too large');
            err.code = 'IMAGE_TOO_LARGE';
            throw err;
          }
          const dl = await c.download(uid, targetPart, {
            uid: true,
            chunkSize: 512 * 1024,
            maxBytes: MAX_INLINE_IMAGE_BYTES,
          });
          if (!dl?.content) {
            const err = new Error('Image not found');
            err.code = 'IMAGE_NOT_FOUND';
            throw err;
          }
          res.set('Content-Type', entry.type === 'image/jpg' ? 'image/jpeg' : entry.type);
          res.set('Cache-Control', 'private, max-age=600');
          res.set('X-Content-Type-Options', 'nosniff');
          res.set('Content-Security-Policy', "default-src 'none'; sandbox");
          res.set('Referrer-Policy', 'no-referrer');
          res.set('Cross-Origin-Resource-Policy', 'cross-origin');
          if (typeof res.on === 'function') {
            res.on('close', () => {
              if (!res.writableEnded && typeof dl.content.destroy === 'function') dl.content.destroy();
            });
          }
          await pipeline(dl.content, res);
        } finally {
          lock.release();
        }
      }, { retry: true });
      return;
    }

    const idx = Number(ref.slice(7));
    const map = await loadInlineImagesForMessage({ folder, uidValidity, uid });
    const img = map.get(idx);
    if (!img) return res.status(404).end();
    res.set('Content-Type', img.mime === 'image/jpg' ? 'image/jpeg' : img.mime);
    res.set('Cache-Control', 'private, max-age=600');
    res.set('X-Content-Type-Options', 'nosniff');
    res.set('Content-Security-Policy', "default-src 'none'; sandbox");
    res.set('Referrer-Policy', 'no-referrer');
    res.set('Cross-Origin-Resource-Policy', 'cross-origin');
    res.send(img.buf);
  } catch (error) {
    if (res.headersSent) {
      if (typeof res.end === 'function') res.end();
      return;
    }
    if (error.code === 'IMAGE_NOT_FOUND' || error.code === 'MESSAGE_NOT_FOUND') {
      return res.status(404).end();
    }
    if (error.code === 'IMAGE_TOO_LARGE') {
      return res.status(413).end();
    }
    return res.status(502).end();
  }
});

app.use('/api', (req, res, next) => {
  res.set('Cache-Control', 'no-store');
  res.vary('Origin');
  res.vary('Sec-Fetch-Site');
  const site = req.get('Sec-Fetch-Site');
  const origin = req.get('Origin');
  const host = req.get('Host');
  const protocol = secureCookie ? 'https' : req.protocol;
  if (site === 'cross-site' || site === 'same-site' ||
      (origin !== undefined && !matchesOrigin(origin, host, protocol))) {
    return res.status(403).json({ error: 'Chỉ hỗ trợ yêu cầu từ trang Gaia Mail' });
  }
  next();
});
const fs = require('fs');
const staticIndex = path.join(__dirname, 'static', 'index.html');
const rootIndex = path.join(__dirname, 'index.html');
app.get('/', async (req, res, next) => {
  try {
    const html = fs.existsSync(staticIndex)
      ? await fs.promises.readFile(staticIndex)
      : await fs.promises.readFile(rootIndex);
    res.type('html').send(html);
  } catch (error) {
    if (error.code !== 'ENOENT') return next(error);
    res.status(404).send('Không tìm thấy index.html. Hãy đặt file index.html vào thư mục static, cạnh server.js.');
  }
});

let coldStart = true;
const perfNow = () => (typeof performance !== 'undefined' && typeof performance.now === 'function' ? performance.now() : Date.now());
const elapsedMs = start => Math.max(0, Math.round(perfNow() - start));
function formatServerTiming(t) {
  if (!t || typeof t !== 'object') return '';
  const entries = [];
  const add = (name, val, desc) => {
    if (typeof val === 'number' && Number.isFinite(val)) {
      entries.push(desc ? `${name};dur=${val};desc="${desc}"` : `${name};dur=${val}`);
    }
  };
  add('total', t.totalMs);
  add('db', t.dbLookupMs ?? t.dbQueryMs ?? t.dbMetaMs);
  add('sync', t.syncMs ?? t.deltaMs);
  add('backfill', t.backfillMs);
  add('bodies', t.bodiesMs);
  add('imap_conn', t.imapConnectMs, t.imapPort ? `port-${t.imapPort}` : undefined);
  add('imap_lock', t.imapLockMs);
  add('imap_preview', t.imapPreviewMs);
  add('imap_body', t.imapBodyMs, t.fetchMode || undefined);
  add('imap_seen', t.imapSeenMs);
  add('imap_list', t.imapListMs);
  add('parse', t.parseMs);
  add('db_save', t.dbSaveMs);
  return entries.join(', ');
}

const wrap = fn => async (req, res) => {
  const reqStart = perfNow();
  const isCold = coldStart;
  coldStart = false;
  try {
    const result = await fn(req);
    if (result && typeof result === 'object' && !Array.isArray(result) && result._timing) {
      result._timing.totalMs = elapsedMs(reqStart);
      result._timing.coldStart = isCold;
      if (typeof res.set === 'function') {
        const st = formatServerTiming(result._timing);
        if (st) res.set('Server-Timing', st);
      }
      console.log('[perf]', JSON.stringify({ path: req.path, ...result._timing }));
    }
    res.json(result);
  } catch (error) {
    if (req.path === '/api/message' || req.path === '/api/list' || req.path === '/api/sync') {
      console.log('[perf]', JSON.stringify({
        path: req.path,
        error: error?.code || 'ERR',
        totalMs: elapsedMs(reqStart),
        coldStart: isCold,
      }));
    }
    if (error.code === 'MAILBOX_CHANGED') {
      return res.status(409).json({ error: 'Hộp thư đã thay đổi. Hãy làm mới danh sách.' });
    }
    if (error.code === 'MESSAGE_NOT_FOUND') {
      return res.status(404).json({ error: 'Không tìm thấy thư.' });
    }
    if (error.code === 'INVALID_SENT_COPY') {
      return res.status(400).json({ error: 'Bản sao thư không hợp lệ.', code: 'INVALID_SENT_COPY' });
    }
    if (['ETIMEOUT', 'ETIMEDOUT', 'CONNECT_TIMEOUT', 'GREETING_TIMEOUT', 'LockTimeout'].includes(error.code)) {
      console.error('API request failed:', {
        method: req.method,
        path: req.path,
        code: error?.code,
        responseStatus: error?.responseStatus,
        serverResponseCode: error?.serverResponseCode,
        message: error?.message,
      });
      return res.status(504).json({ error: 'Máy chủ thư phản hồi quá chậm. Hãy thử lại.' });
    }
    console.error('API request failed:', {
      method: req.method,
      path: req.path,
      code: error?.code,
      responseStatus: error?.responseStatus,
      serverResponseCode: error?.serverResponseCode,
      message: error?.message,
    });
    res.status(400).json({ error: 'Yêu cầu không thành công' });
  }
};
function sessionToken(req) {
  const pair = (req.headers.cookie || '').split(';').map(s => s.trim()).find(s => s.startsWith(COOKIE + '='));
  try { return pair ? decodeURIComponent(pair.slice(COOKIE.length + 1)) : ''; } catch { return ''; }
}
function signSession(payload) {
  return crypto.createHmac('sha256', sessionKey).update(payload).digest('base64url');
}
function session(req) {
  if (!sessionKey) return null;
  const match = /^(v1\.([A-Za-z0-9_-]{43})\.([0-9]{1,16}))\.([A-Za-z0-9_-]{43})$/.exec(sessionToken(req));
  if (!match) return null;
  const [, payload, nonce, expiry, signature] = match;
  const expires = Number(expiry);
  if (!Number.isSafeInteger(expires) || expires <= Date.now() || revokedSessions.has(nonce)) return null;
  if (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(signSession(payload)))) return null;
  return { nonce, expires };
}
function requireSession(req, res, next) {
  req.mailSession = session(req);
  if (!req.mailSession) return res.status(401).json({ error: 'Phiên đăng nhập đã hết hạn' });
  next();
}
function revokeSession(value) {
  if (!value) return;
  const now = Date.now();
  for (const [nonce, expires] of revokedSessions) if (expires <= now) revokedSessions.delete(nonce);
  // This retains revocation for the current worker; other workers validate the signed expiry.
  if (revokedSessions.size >= 1024) revokedSessions.delete(revokedSessions.keys().next().value);
  revokedSessions.set(value.nonce, value.expires);
}
function issueSession(req, res) {
  revokeSession(session(req));
  const nonce = crypto.randomBytes(32).toString('base64url');
  const payload = `v1.${nonce}.${Date.now() + SESSION_TTL}`;
  res.cookie(COOKIE, `${payload}.${signSession(payload)}`, { ...cookieOptions, maxAge: SESSION_TTL });
}
function need() { if (!creds) throw new Error('Mailbox configuration unavailable'); return creds; }

function createImapClient(c, endpoint) {
  const client = new ImapFlow({
    host: HOST,
    ...endpoint,
    auth: { user: c.user, pass: c.pass },
    logger: false,
    // The app reads on demand; a shared connection does not need to enter IDLE.
    disableAutoIdle: true,
    connectionTimeout: IMAP_CONNECT_TIMEOUT,
    greetingTimeout: IMAP_CONNECT_TIMEOUT,
    socketTimeout: IMAP_TIMEOUT,
  });
  const discardIfCurrent = () => {
    if (imap === client) imap = null;
  };
  client.on('error', discardIfCurrent);
  client.on('close', discardIfCurrent);
  return client;
}
function closeImap(client) {
  if (!client) return;
  if (client.usable) client.logout().catch(() => client.close());
  else client.close();
}
function discardImap(client) {
  if (imap === client) imap = null;
  closeImap(client);
}
function connectBestImap(current) {
  const endpoints = [
    ...IMAP_ENDPOINTS.filter(endpoint => endpoint.port === preferredImapPort),
    ...IMAP_ENDPOINTS.filter(endpoint => endpoint.port !== preferredImapPort),
  ];
  return new Promise((resolve, reject) => {
    let settled = false;
    let startedCount = 0;
    let failedCount = 0;
    let lastError;
    let fallbackTimer = null;
    const activeClients = new Set();

    const clearFallback = () => {
      if (fallbackTimer) {
        clearTimeout(fallbackTimer);
        fallbackTimer = null;
      }
    };

    const closeRemaining = winner => {
      for (const other of activeClients) {
        if (other !== winner) closeImap(other);
      }
      activeClients.clear();
    };

    const startAttempt = index => {
      if (settled || index >= endpoints.length) return;
      startedCount = Math.max(startedCount, index + 1);
      const endpoint = endpoints[index];
      const client = createImapClient(current, endpoint);
      activeClients.add(client);

      client.connect().then(() => {
        if (!client.usable) throw new Error('Kết nối IMAP không sẵn sàng');
        if (settled) {
          activeClients.delete(client);
          closeImap(client);
          return;
        }
        settled = true;
        clearFallback();
        preferredImapPort = endpoint.port;
        imapLastActivityAt = Date.now();
        const previous = imap;
        imap = client;
        closeRemaining(client);
        if (previous && previous !== client) closeImap(previous);
        resolve(client);
      }).catch(error => {
        activeClients.delete(client);
        closeImap(client);
        if (settled) return;
        if (!lastError || error?.authenticationFailed) lastError = error;
        failedCount++;
        if (error?.authenticationFailed) {
          settled = true;
          clearFallback();
          closeRemaining(null);
          reject(error);
          return;
        }
        if (index === 0 && startedCount < endpoints.length) {
          clearFallback();
          startAttempt(1);
          return;
        }
        if (failedCount >= endpoints.length) {
          settled = true;
          clearFallback();
          reject(lastError);
        }
      });
    };

    startAttempt(0);
    if (endpoints.length > 1) {
      fallbackTimer = setTimeout(() => {
        fallbackTimer = null;
        startAttempt(1);
      }, IMAP_FALLBACK_DELAY);
    }
  });
}
function probeImapAlive(client) {
  return new Promise(resolve => {
    let done = false;
    let timer = null;
    const finish = ok => {
      if (done) return;
      done = true;
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      resolve(ok);
    };
    timer = setTimeout(() => finish(false), IMAP_PROBE_TIMEOUT);
    Promise.resolve()
      .then(() => client.noop())
      .then(() => finish(Boolean(client.usable)))
      .catch(() => finish(false));
  });
}
function connectForCurrentCredentials() {
  const current = need();
  if (imap && imap.usable) {
    if (imapConnect) return imapConnect;
    if (imapActiveOps > 0 || Date.now() - imapLastActivityAt < IMAP_IDLE_PROBE_MS || typeof imap.noop !== 'function') {
      return Promise.resolve(imap);
    }
    const candidate = imap;
    const promise = probeImapAlive(candidate).then(alive => {
      if (alive && imap === candidate && candidate.usable) {
        imapLastActivityAt = Date.now();
        return candidate;
      }
      discardImap(candidate);
      return connectBestImap(current);
    });
    imapConnect = promise;
    promise.then(() => {
      if (imapConnect === promise) imapConnect = null;
    }, () => {
      if (imapConnect === promise) imapConnect = null;
    });
    return promise;
  }
  if (imapConnect) return imapConnect;
  const promise = connectBestImap(current);
  imapConnect = promise;
  promise.then(() => {
    if (imapConnect === promise) imapConnect = null;
  }, () => {
    if (imapConnect === promise) imapConnect = null;
  });
  return promise;
}
function isStaleImapError(client, error) {
  return !client?.usable || RETRYABLE_IMAP_ERRORS.has(error?.code);
}
async function withImap(fn, { retry = false, timing = null } = {}) {
  const tConn = perfNow();
  const reused = Boolean(imap && imap.usable);
  const client = await connectForCurrentCredentials();
  if (timing) {
    timing.imapReused = reused;
    timing.imapConnectMs = (timing.imapConnectMs || 0) + elapsedMs(tConn);
    timing.imapPort = client?.port ?? preferredImapPort ?? null;
  }
  imapActiveOps++;
  try {
    return await fn(client);
  } catch (error) {
    if (!retry || !reused || !isStaleImapError(client, error)) throw error;
    discardImap(client);
    const tRetry = perfNow();
    const freshClient = await connectForCurrentCredentials();
    if (timing) {
      timing.imapRetried = true;
      timing.imapConnectMs = (timing.imapConnectMs || 0) + elapsedMs(tRetry);
      timing.imapPort = freshClient?.port ?? preferredImapPort ?? null;
    }
    return await fn(freshClient);
  } finally {
    imapActiveOps = Math.max(0, imapActiveOps - 1);
    imapLastActivityAt = Date.now();
  }
}
const fmtAddr = a => (a || []).map(x => `${x.name || ''} <${x.address || ''}>`).join(', ');

function checkUidValidity(mailbox, expected) {
  const current = mailbox.uidValidity?.toString() ?? null;
  if (expected != null && expected !== current) {
    const error = new Error('Mailbox UIDVALIDITY changed');
    error.code = 'MAILBOX_CHANGED';
    throw error;
  }
  return current;
}

const messageEnvelope = { uid: true, flags: true, envelope: true };
const messagePreviewBytes = 256 * 1024;
const maxBackfillPartBytes = 2 * 1024 * 1024;
const maxInteractivePartBytes = 12 * 1024 * 1024;
const MAX_ATTACHMENT_DOWNLOAD_BYTES = 20 * 1024 * 1024;
const BASE64_DATA_URI_RE = /\[?data:[a-z0-9.+-]+\/[a-z0-9.+-]+(?:;[^,\s\]]*)?;base64,[A-Za-z0-9+/=\r\n]+\]?/gi;
const CSS_DATA_URI_RE = /url\(\s*['"]?data:[^)]+\)/gi;

function stripDataStyle(attribs) {
  if (typeof attribs?.style === 'string' && /data:/i.test(attribs.style)) {
    attribs.style = attribs.style.replace(CSS_DATA_URI_RE, 'none');
  }
  return attribs;
}

function buildMailHtmlOptions(cidMap = null, inlineCollector = null) {
  return {
    allowedTags: [...sanitizeHtml.defaults.allowedTags, 'img', 'font'],
    allowedAttributes: {
      a: ['href', 'name', 'target', 'rel'],
      img: ['src', 'alt', 'width', 'height', 'loading', 'decoding', 'class', 'data-img-ref'],
      span: ['class'],
      '*': ['style'],
    },
    allowedClasses: {
      span: ['img-placeholder'],
      img: ['mail-img'],
    },
    allowedSchemes: ['http', 'https', 'mailto'],
    allowedSchemesByTag: { img: ['https'] },
    transformTags: {
      a: (tagName, attribs) => ({
        tagName,
        attribs: { ...stripDataStyle(attribs), target: '_blank', rel: 'noopener noreferrer' },
      }),
      img: (_tagName, attribs) => {
        const cleaned = stripDataStyle({ ...attribs });
        const source = cleaned.src?.trim();
        const alt = typeof cleaned.alt === 'string' ? cleaned.alt.trim().slice(0, 120) : '';
        if (source && /^(?:https?:)?\/\//i.test(source)) {
          cleaned.src = /^\/\//.test(source) ? `https:${source}` : source.replace(/^http:/i, 'https:');
          cleaned.loading = 'lazy';
          cleaned.decoding = 'async';
          return { tagName: 'img', attribs: cleaned };
        }
        if (source && /^cid:/i.test(source) && cidMap) {
          const cidEntry = cidMap.get(normalizeCid(source));
          if (cidEntry?.part) {
            delete cleaned.src;
            cleaned['data-img-ref'] = `part:${cidEntry.part}`;
            cleaned.class = 'mail-img';
            if (!alt) cleaned.alt = 'Đang tải ảnh';
            return { tagName: 'img', attribs: cleaned };
          }
        }
        const dataMatch = source ? INLINE_DATA_IMAGE_RE.exec(source) : null;
        if (dataMatch && inlineCollector) {
          const idx = inlineCollector.nextIndex++;
          const mime = dataMatch[1].toLowerCase();
          const b64 = dataMatch[2].replace(/\s+/g, '');
          const estBytes = Math.floor(b64.length * 3 / 4);
          if (estBytes <= MAX_INLINE_IMAGE_BYTES && inlineCollector.totalBytes + estBytes <= 15 * 1024 * 1024) {
            const buf = Buffer.from(b64, 'base64');
            inlineCollector.totalBytes += buf.length;
            inlineCollector.map.set(idx, { mime, buf });
          }
          delete cleaned.src;
          cleaned['data-img-ref'] = `inline:${idx}`;
          cleaned.class = 'mail-img';
          if (!alt) cleaned.alt = 'Đang tải ảnh';
          return { tagName: 'img', attribs: cleaned };
        }
        return {
          tagName: 'span',
          attribs: { class: 'img-placeholder' },
          text: alt ? `[Ảnh: ${alt}]` : '[Khung ảnh]',
        };
      },
      '*': (tagName, attribs) => ({ tagName, attribs: stripDataStyle(attribs) }),
    },
  };
}

function sentFolderFromList(folders) {
  const usable = folders.filter(f => {
    const flags = new Set([...(f.flags || [])].map(x => String(x).toLowerCase()));
    return !flags.has('\\noselect') && !flags.has('\\nonexistent');
  });
  const marked = usable.filter(f =>
    (String(f.specialUse || '').toLowerCase() === '\\sent' && f.specialUseSource === 'extension') ||
    [...(f.flags || [])].some(x => String(x).toLowerCase() === '\\sent'));
  if (marked.length === 1) return marked[0].path;
  if (marked.length > 1) return null;
  const conventional = new Set(['sent', 'sent mail', 'sent items', 'sent messages', 'đã gửi', 'da gui']);
  const named = usable.filter(f => {
    const name = String(f.name || String(f.path).split(f.delimiter || '.').pop()).trim().toLocaleLowerCase();
    return conventional.has(name);
  });
  return named.length === 1 ? named[0].path : null;
}

app.post('/api/login', express.json({ limit: '1kb' }), async (req, res) => {
  if (!creds || !PIN_HASH) return res.status(503).json({ error: 'Đăng nhập hiện không khả dụng' });
  const now = Date.now();
  failedLogins = failedLogins.filter(time => time > now - LOGIN_WINDOW);
  if (failedLogins.length >= LOGIN_LIMIT) {
    res.set('Retry-After', String(Math.ceil((failedLogins[0] + LOGIN_WINDOW - now) / 1000)));
    return res.status(429).json({ error: 'Bạn đã nhập sai nhiều lần. Hãy thử lại sau.' });
  }
  const pin = req.body?.pin;
  if (!validPin(pin) || !crypto.timingSafeEqual(hashPin(pin), PIN_HASH)) {
    failedLogins.push(now);
    return res.status(401).json({ error: 'Mã PIN không đúng' });
  }
  try {
    await connectForCurrentCredentials();
  } catch {
    return res.status(502).json({ error: 'Không thể kết nối hộp thư' });
  }
  failedLogins = [];
  issueSession(req, res);
  res.json({ ok: true, cacheId });
});

app.use('/api', requireSession, express.json({ limit: '4.5mb' }));
app.get('/api/session', (req, res) => res.json({ authenticated: true, cacheId }));
app.post('/api/logout', (req, res) => {
  revokeSession(req.mailSession);
  res.clearCookie(COOKIE, cookieOptions);
  res.json({ ok: true });
});

const SYNC_INITIAL_LIMIT = 150;
const SYNC_RECENT_WINDOW = 60;
const SYNC_BACKFILL_ENVELOPES_LIMIT = 200;
const SYNC_BODY_BATCH_SIZE = 8;
const SYNC_BODY_BUDGET_MS = 4_000;
const useDb = () => Boolean(db.isEnabled() && cacheId);

async function safeDb(label, fn) {
  if (!useDb()) return null;
  try {
    return await fn();
  } catch (error) {
    console.error('Neon DB error:', { label, code: error?.code, message: error?.message });
    return null;
  }
}

async function syncFoldersFromImap() {
  const paths = await withImap(async client => (await client.list()).map(f => f.path), { retry: true });
  await safeDb('replaceFolders', () => db.replaceFolders(cacheId, paths));
  return paths;
}

function mapEnvelopeMessage(message) {
  return {
    uid: message.uid,
    seen: Boolean(message.flags?.has('\\Seen')),
    from: fmtAddr(message.envelope?.from),
    to: fmtAddr(message.envelope?.to),
    subject: message.envelope?.subject || '(không có tiêu đề)',
    date: message.envelope?.date,
  };
}

async function syncFolderFromImap(rawFolder) {
  const folder = folderKey(rawFolder);
  const existingMeta = await safeDb('getFolderMeta', () => db.getFolderMeta(cacheId, folder));
  const maxUid = existingMeta?.uidValidity
    ? (await safeDb('getMaxUid', () => db.getMaxUid(cacheId, folder, existingMeta.uidValidity))) || 0
    : 0;

  const imapResult = await withImap(async c => {
    const lock = await c.getMailboxLock(folder, { acquireTimeout: MAILBOX_LOCK_TIMEOUT });
    try {
      const total = c.mailbox.exists;
      const uidValidity = c.mailbox.uidValidity?.toString() ?? null;
      const fullSync = !existingMeta?.syncedAt || existingMeta.uidValidity !== uidValidity;

      if (fullSync) {
        const start = total >= 1 ? Math.max(1, total - SYNC_INITIAL_LIMIT + 1) : 0;
        const items = [];
        if (total >= 1) {
          for await (const message of c.fetch(`${start}:${total}`, messageEnvelope)) {
            if (Number.isSafeInteger(message.uid)) items.push(mapEnvelopeMessage(message));
          }
        }
        return { fullSync: true, uidValidity, total, start, items };
      }

      if (total === 0) {
        return { fullSync: false, empty: true, uidValidity, total: 0 };
      }

      const newItems = [];
      const searchRange = maxUid > 0 ? `${maxUid + 1}:*` : '1:*';
      const foundUids = await c.search({ uid: searchRange }, { uid: true });
      const newUids = Array.isArray(foundUids) ? foundUids.filter(uid => Number.isSafeInteger(uid) && uid > maxUid) : [];
      if (newUids.length) {
        for await (const message of c.fetch(newUids, messageEnvelope, { uid: true })) {
          if (Number.isSafeInteger(message.uid)) newItems.push(mapEnvelopeMessage(message));
        }
      }

      const windowStart = Math.max(1, total - SYNC_RECENT_WINDOW + 1);
      const windowItems = [];
      for await (const message of c.fetch(`${windowStart}:${total}`, { uid: true, flags: true })) {
        if (Number.isSafeInteger(message.uid)) {
          windowItems.push({ uid: message.uid, seen: Boolean(message.flags?.has('\\Seen')) });
        }
      }
      return { fullSync: false, empty: false, uidValidity, total, newItems, windowItems, windowStart };
    } finally {
      lock.release();
    }
  }, { retry: true });

  const syncedAt = new Date();
  if (!useDb() || !imapResult.uidValidity) {
    return { uidValidity: imapResult.uidValidity, total: imapResult.total, changed: true, syncedAt: syncedAt.toISOString() };
  }

  if (imapResult.fullSync) {
    if (existingMeta?.uidValidity && existingMeta.uidValidity !== imapResult.uidValidity) {
      await safeDb('clearOldValidity', () => db.clearFolderMessages(cacheId, folder, imapResult.uidValidity));
    }
    await safeDb('upsertEnvelopes', () => db.upsertEnvelopes(cacheId, folder, imapResult.uidValidity, imapResult.items));
    let minUid = null;
    for (const item of imapResult.items) {
      if (minUid === null || item.uid < minUid) minUid = item.uid;
    }
    const fullySynced = imapResult.total === 0 || imapResult.start <= 1;
    await safeDb('updateFolderMeta', () => db.updateFolderMeta(cacheId, folder, {
      uidValidity: imapResult.uidValidity,
      total: imapResult.total,
      oldestSyncedUid: minUid,
      fullySynced,
      syncedAt,
    }));
    return { uidValidity: imapResult.uidValidity, total: imapResult.total, changed: true, syncedAt: syncedAt.toISOString() };
  }

  if (imapResult.empty) {
    await safeDb('clearEmptyFolder', () => db.clearFolderMessages(cacheId, folder));
    await safeDb('updateFolderMeta', () => db.updateFolderMeta(cacheId, folder, {
      uidValidity: imapResult.uidValidity,
      total: 0,
      oldestSyncedUid: null,
      fullySynced: true,
      syncedAt,
    }));
    return { uidValidity: imapResult.uidValidity, total: 0, changed: existingMeta.total !== 0, syncedAt: syncedAt.toISOString() };
  }

  if (imapResult.newItems.length) {
    await safeDb('upsertNewEnvelopes', () => db.upsertEnvelopes(cacheId, folder, imapResult.uidValidity, imapResult.newItems));
  }
  const reconciled = await safeDb('reconcileRecentWindow', () =>
    db.reconcileRecentWindow(cacheId, folder, imapResult.uidValidity, imapResult.windowItems, imapResult.windowStart === 1),
  );
  let oldestSyncedUid = existingMeta.oldestSyncedUid;
  for (const item of imapResult.newItems) {
    if (oldestSyncedUid === null || item.uid < oldestSyncedUid) oldestSyncedUid = item.uid;
  }
  await safeDb('updateFolderMeta', () => db.updateFolderMeta(cacheId, folder, {
    uidValidity: imapResult.uidValidity,
    total: imapResult.total,
    oldestSyncedUid,
    fullySynced: existingMeta.fullySynced,
    syncedAt,
  }));
  const changed = imapResult.newItems.length > 0 || Boolean(reconciled) || imapResult.total !== existingMeta.total;
  return { uidValidity: imapResult.uidValidity, total: imapResult.total, changed, syncedAt: syncedAt.toISOString(), fullySynced: existingMeta.fullySynced };
}

async function backfillOlderEnvelopes(rawFolder, meta) {
  const folder = folderKey(rawFolder);
  if (!useDb() || !meta?.uidValidity || meta.fullySynced) {
    return { backfilledCount: 0, fullySynced: Boolean(meta?.fullySynced) };
  }
  if (!meta.oldestSyncedUid || meta.oldestSyncedUid <= 1) {
    await safeDb('markFullySynced', () => db.updateFolderMeta(cacheId, folder, {
      uidValidity: meta.uidValidity,
      total: meta.total,
      oldestSyncedUid: meta.oldestSyncedUid,
      fullySynced: true,
      syncedAt: meta.syncedAt || new Date(),
    }));
    return { backfilledCount: 0, fullySynced: true };
  }

  const fetched = await withImap(async c => {
    const lock = await c.getMailboxLock(folder, { acquireTimeout: MAILBOX_LOCK_TIMEOUT });
    try {
      checkUidValidity(c.mailbox, meta.uidValidity);
      const foundUids = await c.search({ uid: `1:${meta.oldestSyncedUid - 1}` }, { uid: true });
      const olderUids = Array.isArray(foundUids)
        ? foundUids.filter(uid => Number.isSafeInteger(uid) && uid < meta.oldestSyncedUid).sort((a, b) => a - b)
        : [];
      const batchUids = olderUids.slice(-SYNC_BACKFILL_ENVELOPES_LIMIT);
      const items = [];
      if (batchUids.length) {
        for await (const message of c.fetch(batchUids, messageEnvelope, { uid: true })) {
          if (Number.isSafeInteger(message.uid)) items.push(mapEnvelopeMessage(message));
        }
      }
      return { total: c.mailbox.exists, items, fullySynced: olderUids.length <= SYNC_BACKFILL_ENVELOPES_LIMIT };
    } finally {
      lock.release();
    }
  }, { retry: true });

  if (fetched.items.length) {
    await safeDb('backfillEnvelopesUpsert', () => db.upsertEnvelopes(cacheId, folder, meta.uidValidity, fetched.items));
  }
  let oldestSyncedUid = meta.oldestSyncedUid;
  for (const item of fetched.items) {
    if (oldestSyncedUid === null || item.uid < oldestSyncedUid) oldestSyncedUid = item.uid;
  }
  await safeDb('backfillEnvelopesMeta', () => db.updateFolderMeta(cacheId, folder, {
    uidValidity: meta.uidValidity,
    total: fetched.total,
    oldestSyncedUid,
    fullySynced: fetched.fullySynced,
    syncedAt: meta.syncedAt || new Date(),
  }));
  return { backfilledCount: fetched.items.length, fullySynced: fetched.fullySynced };
}

async function syncBodiesBatch(rawFolder, uidValidity, limit = SYNC_BODY_BATCH_SIZE) {
  const folder = folderKey(rawFolder);
  if (!useDb() || !uidValidity) return { syncedBodies: 0, remainingBodies: 0 };
  const uids = await safeDb('getUncachedBodyUids', () => db.getUncachedBodyUids(cacheId, folder, uidValidity, limit));
  if (!Array.isArray(uids) || !uids.length) {
    return { syncedBodies: 0, remainingBodies: 0 };
  }

  const startedAt = Date.now();
  const { rawItems, skippedUids } = await withImap(async c => {
    const lock = await c.getMailboxLock(folder, { acquireTimeout: MAILBOX_LOCK_TIMEOUT });
    try {
      checkUidValidity(c.mailbox, uidValidity);
      const fetched = [];
      for await (const msg of c.fetch(uids, {
        uid: true,
        source: { start: 0, maxLength: messagePreviewBytes },
        size: true,
        envelope: true,
        bodyStructure: true,
      }, { uid: true })) {
        fetched.push(msg);
      }
      const items = [];
      const skipped = [];
      const seenUids = new Set();
      let budgetExceeded = false;
      for (const msg of fetched) {
        if (!Number.isSafeInteger(msg.uid)) continue;
        seenUids.add(msg.uid);
        if (Date.now() - startedAt >= SYNC_BODY_BUDGET_MS) {
          budgetExceeded = true;
          break;
        }
        const content = await readMessageContent(c, msg.uid, msg, { allowFullFallback: false });
        if (content?.source || content?.emptyBody) items.push({ uid: msg.uid, content });
        else skipped.push(msg.uid);
      }
      if (!budgetExceeded) {
        for (const uid of uids) {
          if (!seenUids.has(uid)) skipped.push(uid);
        }
      }
      return { rawItems: items, skippedUids: skipped };
    } finally {
      lock.release();
    }
  }, { retry: true });

  let syncedBodies = 0;
  for (const { uid, content } of rawItems) {
    const parsed = await parseSanitizedMessage(content);
    const saved = await safeDb('saveSyncedBody', () =>
      db.saveMessageBody(cacheId, folder, uidValidity, uid, parsed, { seen: false }),
    );
    if (saved) syncedBodies++;
    else skippedUids.push(uid);
  }
  if (skippedUids.length) {
    await safeDb('markBodiesAttempted', () => db.markBodiesAttempted(cacheId, folder, uidValidity, skippedUids));
  }
  const remainingBodies = (await safeDb('countUncachedBodies', () => db.countUncachedBodies(cacheId, folder, uidValidity))) ?? 0;
  return { syncedBodies, remainingBodies };
}

app.get('/api/folders', wrap(async req => {
  if (useDb() && req.query.refresh !== '1') {
    const cached = await safeDb('getFolders', () => db.getFolders(cacheId));
    if (Array.isArray(cached) && cached.length) return cached;
  }
  return syncFoldersFromImap();
}));

function parseCalendarDate(value) {
  if (typeof value !== 'string' || !/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(value) || value.startsWith('0000')) {
    return null;
  }
  const date = new Date(`${value}T00:00:00.000Z`);
  return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value ? date : null;
}

function sentDateCriteria(from, to) {
  const criteria = {};
  if (from) criteria.sentSince = from;
  if (to) {
    if (from?.getTime() === to.getTime()) return { sentOn: to };
    // IMAP SENTBEFORE is exclusive, so include the end date by advancing one day.
    if (to.toISOString().slice(0, 10) !== '9999-12-31') {
      criteria.sentBefore = new Date(to.getTime() + 86_400_000);
    }
  }
  return criteria;
}

function parseSearchTerm(value) {
  if (value === undefined) return '';
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (trimmed.length > 200 || /[\r\n\0]/.test(trimmed)) return null;
  return trimmed;
}

function buildSearchCriteria({ dateFrom, dateTo, account, subject }) {
  const criteria = dateFrom || dateTo ? sentDateCriteria(dateFrom, dateTo) : {};
  if (account) criteria.or = [{ from: account }, { to: account }];
  if (subject) criteria.subject = subject;
  return Object.keys(criteria).length ? criteria : null;
}

async function readList(c, folder, { page, before, expectedValidity, searchCriteria }) {
  const lock = await c.getMailboxLock(folder, { acquireTimeout: MAILBOX_LOCK_TIMEOUT });
  try {
    let total = c.mailbox.exists;
    const uidValidity = checkUidValidity(c.mailbox, expectedValidity);
    let messages;
    let hasOlder;
    if (searchCriteria || before !== null) {
      const criteria = searchCriteria || (before > 1 ? { uid: `1:${before - 1}` } : null);
      const uids = total && criteria ? await c.search(criteria, { uid: true }) : [];
      if (!Array.isArray(uids)) throw new Error('IMAP UID search failed');
      if (searchCriteria) total = uids.length;
      const eligible = searchCriteria && before !== null ? uids.filter(uid => uid < before) : uids;
      eligible.sort((a, b) => a - b);
      const end = eligible.length - (before === null ? page * PAGE_SIZE : 0);
      if (end > 0) {
        const start = Math.max(0, end - PAGE_SIZE);
        hasOlder = start > 0;
        messages = c.fetch(eligible.slice(start, end), messageEnvelope, { uid: true });
      }
    } else {
      const end = total - page * PAGE_SIZE;
      if (end >= 1) {
        const start = Math.max(1, end - PAGE_SIZE + 1);
        hasOlder = start > 1;
        messages = c.fetch(`${start}:${end}`, messageEnvelope);
      }
    }
    const items = [];
    if (messages) {
      for await (const message of messages) {
        if (!Number.isSafeInteger(message.uid)) continue;
        items.push({
          uid: message.uid,
          seen: Boolean(message.flags?.has('\\Seen')),
          from: fmtAddr(message.envelope?.from),
          to: fmtAddr(message.envelope?.to),
          subject: message.envelope?.subject || '(không có tiêu đề)',
          date: message.envelope?.date,
        });
      }
    }
    items.sort((a, b) => b.uid - a.uid);
    const nextBefore = hasOlder && items.length ? items[items.length - 1].uid : null;
    return { total, uidValidity, nextBefore, items };
  } finally { lock.release(); }
}

app.get('/api/list', wrap(async req => {
  const folder = req.query.folder || 'INBOX';
  const page = Number(req.query.page || 0);
  const before = parseUid(req.query.before);
  const dateFrom = parseCalendarDate(req.query.dateFrom);
  const dateTo = parseCalendarDate(req.query.dateTo);
  const account = parseSearchTerm(req.query.account);
  const subject = parseSearchTerm(req.query.subject);
  const refresh = req.query.refresh === '1';
  if (typeof folder !== 'string' || !Number.isSafeInteger(page) || page < 0 ||
      (req.query.before !== undefined && before === null) ||
      (req.query.dateFrom !== undefined && !dateFrom) ||
      (req.query.dateTo !== undefined && !dateTo) ||
      (dateFrom && dateTo && dateFrom > dateTo)) {
    throw new Error('Thư mục hoặc trang không hợp lệ');
  }
  if (account === null || subject === null) {
    throw new Error('Từ khóa tìm kiếm không hợp lệ');
  }
  const normalizedFolder = folderKey(folder);
  const searchCriteria = buildSearchCriteria({ dateFrom, dateTo, account, subject });
  const hasFilter = Boolean(searchCriteria);
  const timing = { folder: normalizedFolder, hasFilter, refresh, before: before ?? null };

  if (useDb()) {
    const tMeta = perfNow();
    let meta = await safeDb('getFolderMeta', () => db.getFolderMeta(cacheId, normalizedFolder));
    timing.dbMetaMs = elapsedMs(tMeta);
    if (req.query.uidValidity && meta?.uidValidity && req.query.uidValidity !== meta.uidValidity) {
      const err = new Error('Mailbox UIDVALIDITY changed');
      err.code = 'MAILBOX_CHANGED';
      throw err;
    }
    if (refresh || !meta?.syncedAt) {
      const tSync = perfNow();
      await syncFolderFromImap(normalizedFolder);
      meta = await safeDb('getFolderMetaAfterSync', () => db.getFolderMeta(cacheId, normalizedFolder));
      if (refresh && meta?.uidValidity) {
        await safeDb('resetUncachedBodyAttempts', () => db.resetUncachedBodyAttempts(cacheId, normalizedFolder, meta.uidValidity));
      }
      timing.syncMs = elapsedMs(tSync);
    }

    if (meta?.uidValidity && !(hasFilter && refresh && !meta.fullySynced)) {
      const tQuery = perfNow();
      const dbResult = await safeDb('queryList', () => db.queryList(cacheId, normalizedFolder, {
        uidValidity: meta.uidValidity,
        pageSize: PAGE_SIZE,
        before,
        dateFrom,
        dateTo,
        account,
        subject,
      }));
      timing.dbQueryMs = elapsedMs(tQuery);
      if (dbResult) {
        if (!hasFilter && before !== null && !dbResult.hasMoreInDb && dbResult.items.length < PAGE_SIZE && !meta.fullySynced) {
          const tImapList = perfNow();
          const imapPage = await withImap(client => readList(client, normalizedFolder, {
            page,
            before,
            expectedValidity: meta.uidValidity,
            searchCriteria: null,
          }), { retry: true, timing });
          timing.imapListMs = elapsedMs(tImapList);
          await safeDb('backfillUpsert', () => db.upsertEnvelopes(cacheId, normalizedFolder, meta.uidValidity, imapPage.items));
          const oldest = imapPage.items.length ? imapPage.items[imapPage.items.length - 1].uid : meta.oldestSyncedUid;
          await safeDb('backfillMeta', () => db.updateFolderMeta(cacheId, normalizedFolder, {
            uidValidity: meta.uidValidity,
            total: imapPage.total,
            oldestSyncedUid: oldest,
            fullySynced: !imapPage.nextBefore,
            syncedAt: meta.syncedAt || new Date(),
          }));
          timing.source = 'imap';
          timing.itemsCount = imapPage.items.length;
          return { ...imapPage, _timing: timing };
        }
        const total = dbResult.total !== null ? dbResult.total : meta.total;
        const canFetchOlderFromImap = !hasFilter && !meta.fullySynced && dbResult.items.length > 0;
        const nextBefore = dbResult.nextBefore ?? (canFetchOlderFromImap ? dbResult.items[dbResult.items.length - 1].uid : null);
        const uncachedBodies = !hasFilter
          ? ((await safeDb('countUncachedBodies', () => db.countUncachedBodies(cacheId, normalizedFolder, meta.uidValidity))) ?? 0)
          : 0;
        timing.source = 'db';
        timing.itemsCount = dbResult.items.length;
        return {
          total,
          uidValidity: meta.uidValidity,
          nextBefore,
          items: dbResult.items,
          source: 'db',
          syncedAt: meta.syncedAt,
          fullySynced: meta.fullySynced,
          uncachedBodies,
          _timing: timing,
        };
      }
    }
  }

  const tImapList = perfNow();
  const imapList = await withImap(client => readList(client, normalizedFolder, {
    page,
    before,
    expectedValidity: req.query.uidValidity,
    searchCriteria,
  }), { retry: true, timing });
  timing.imapListMs = elapsedMs(tImapList);
  if (useDb() && imapList.uidValidity && imapList.items.length) {
    await safeDb('upsertFromImapList', () => db.upsertEnvelopes(cacheId, normalizedFolder, imapList.uidValidity, imapList.items));
  }
  timing.source = 'imap';
  timing.itemsCount = imapList.items.length;
  return { ...imapList, _timing: timing };
}));

const validMimePart = part => /^[1-9]\d*(?:\.[1-9]\d*)*$/.test(String(part || ''));

function extractNodeFilename(node) {
  const raw = node?.dispositionParameters?.filename || node?.parameters?.name || '';
  return typeof raw === 'string' ? raw.trim() : '';
}

function normalizeCid(raw) {
  return String(raw || '').trim().replace(/^cid:/i, '').replace(/^<|>$/g, '').toLowerCase();
}

function inspectBodyStructure(structure) {
  if (!structure || typeof structure !== 'object') return null;
  let htmlPart = null;
  let textPart = null;
  const attachments = [];
  const allParts = new Map();
  const cidMap = new Map();

  function walk(node, isRoot) {
    if (!node || typeof node !== 'object') return;
    const type = String(node.type || '').toLowerCase();
    const disp = String(node.disposition || '').toLowerCase();
    const filename = extractNodeFilename(node);
    const part = validMimePart(node.part) ? String(node.part) : null;
    const size = Number.isFinite(node.size) ? node.size : null;

    if (type.startsWith('multipart/')) {
      for (const child of node.childNodes || []) walk(child, false);
      return;
    }

    if (type === 'message/rfc822') {
      const entry = { part, filename: filename || 'message.eml', type, size };
      attachments.push(entry);
      if (part) allParts.set(part, entry);
      return;
    }

    if ((type === 'text/html' || type === 'text/plain') && disp !== 'attachment' && !filename && !node.id) {
      const candidate = { part, type, size, isSinglePart: isRoot && !node.childNodes?.length };
      if (type === 'text/html' && !htmlPart) htmlPart = candidate;
      else if (type === 'text/plain' && !textPart) textPart = candidate;
      return;
    }

    const isSignature = type === 'application/pgp-signature' || type === 'application/pkcs7-signature';
    if (isSignature && disp !== 'attachment' && !filename) return;

    if (node.id && part && SAFE_IMAGE_TYPES.has(type)) {
      const cid = normalizeCid(node.id);
      if (cid) {
        const cidEntry = { part, filename: filename || 'image', type, size };
        cidMap.set(cid, cidEntry);
        allParts.set(part, cidEntry);
      }
    }

    const isSmallCidInline = Boolean(node.id) && disp !== 'attachment' && !filename && size != null && size < 15_000;
    if (isSmallCidInline) return;

    if (filename || disp === 'attachment' || (!type.startsWith('text/') && !node.id)) {
      const entry = {
        part,
        filename: filename || 'tệp',
        type: type || 'application/octet-stream',
        size,
      };
      attachments.push(entry);
      if (part) allParts.set(part, entry);
    }
  }

  walk(structure, true);
  return { htmlPart, textPart, attachments, allParts, cidMap };
}

function buildMimePartSource(mime, body) {
  const headers = Buffer.from(mime.toString('latin1').trimEnd(), 'latin1');
  return Buffer.concat([Buffer.from('MIME-Version: 1.0\r\n'), headers, Buffer.from('\r\n\r\n'), body]);
}

async function readMessageContent(client, uid, message, { allowFullFallback = true } = {}) {
  const inspected = inspectBodyStructure(message.bodyStructure);
  const cidMap = inspected ? inspected.cidMap : null;
  if (message.source && (message.source.length === message.size || message.source.length < messagePreviewBytes)) {
    return {
      source: message.source,
      structuredAttachments: inspected ? inspected.attachments : null,
      cidMap,
      fetchMode: 'preview',
      imapBodyMs: 0,
      rawBytes: message.source.length,
      messageSize: message.size || message.source.length,
    };
  }

  if (inspected && message.envelope && !inspected.htmlPart && !inspected.textPart && inspected.attachments.length > 0) {
    return {
      emptyBody: true,
      envelope: message.envelope,
      structuredAttachments: inspected.attachments,
      fetchMode: 'attachments_only',
      imapBodyMs: 0,
      rawBytes: 0,
      messageSize: message.size || null,
    };
  }

  const primary = inspected && (inspected.htmlPart || inspected.textPart);
  if (inspected && message.envelope && primary) {
    const partCap = allowFullFallback ? maxInteractivePartBytes : maxBackfillPartBytes;
    if (primary.size != null && primary.size > partCap && !allowFullFallback) {
      return null;
    }
    if (!primary.isSinglePart && primary.part && (primary.size == null || primary.size <= partCap)) {
      const header = `${primary.part}.mime`;
      const bodyParts = [header, { key: primary.part, start: 0, maxLength: partCap + 1 }];
      const extraText = primary === inspected.htmlPart &&
        inspected.textPart &&
        !inspected.textPart.isSinglePart &&
        inspected.textPart.part &&
        (inspected.textPart.size == null || inspected.textPart.size <= 256 * 1024)
        ? inspected.textPart
        : null;
      if (extraText) {
        bodyParts.push(`${extraText.part}.mime`, { key: extraText.part, start: 0, maxLength: 256 * 1024 + 1 });
      }
      const tBody = perfNow();
      const result = await client.fetchOne(uid, { bodyParts }, { uid: true });
      const imapBodyMs = elapsedMs(tBody);
      const mime = result?.bodyParts?.get(header);
      const body = result?.bodyParts?.get(primary.part);
      if (mime?.length && body && body.length <= partCap) {
        const source = buildMimePartSource(mime, body);
        let plainSource = null;
        if (extraText) {
          const tMime = result?.bodyParts?.get(`${extraText.part}.mime`);
          const tBodyBuf = result?.bodyParts?.get(extraText.part);
          if (tMime?.length && tBodyBuf && tBodyBuf.length <= 256 * 1024) {
            plainSource = buildMimePartSource(tMime, tBodyBuf);
          }
        }
        return {
          source,
          plainSource,
          envelope: message.envelope,
          structuredAttachments: inspected.attachments,
          cidMap,
          fetchMode: 'body_part',
          imapBodyMs,
          rawBytes: source.length,
          messageSize: message.size || null,
        };
      }
    }
  }
  if (!allowFullFallback) return null;
  const tFull = perfNow();
  const full = await client.fetchOne(uid, { source: true }, { uid: true });
  return {
    source: full?.source,
    structuredAttachments: inspected ? inspected.attachments : null,
    cidMap,
    fetchMode: 'full_source',
    imapBodyMs: elapsedMs(tFull),
    rawBytes: full?.source?.length || 0,
    messageSize: message.size || null,
  };
}

function stripBase64FromText(text) {
  return String(text || '').replace(BASE64_DATA_URI_RE, '[Khung ảnh]');
}

async function parseSanitizedMessage(content, { cacheKey = null } = {}) {
  const envelope = content.envelope;
  if (content.emptyBody) {
    return {
      from: envelope ? fmtAddr(envelope.from) : '',
      to: envelope ? fmtAddr(envelope.to) : '',
      subject: (envelope ? envelope.subject : '') || '',
      date: (envelope ? envelope.date : null) || null,
      html: null,
      text: '',
      attachments: Array.isArray(content.structuredAttachments) ? content.structuredAttachments : [],
    };
  }
  const p = await simpleParser(content.source);
  const inlineCollector = { nextIndex: 0, map: new Map(), totalBytes: 0 };
  const html = p.html ? sanitizeHtml(p.html, buildMailHtmlOptions(content.cidMap, inlineCollector)) : null;
  if (cacheKey && inlineCollector.map.size > 0) {
    rememberInlineImages(cacheKey, inlineCollector.map);
  }
  let plainText = p.text || '';
  if (content.plainSource) {
    try {
      const pp = await simpleParser(content.plainSource);
      if (pp.text) plainText = pp.text;
    } catch { /* fallback to primary parsed text */ }
  }
  const attachments = Array.isArray(content.structuredAttachments)
    ? content.structuredAttachments
    : (p.attachments || []).map(a => ({
      part: null,
      filename: a.filename || 'tệp',
      type: a.contentType || 'application/octet-stream',
      size: Number.isFinite(a.size) ? a.size : null,
    }));
  return {
    from: envelope ? fmtAddr(envelope.from) : p.from?.text || '',
    to: envelope ? fmtAddr(envelope.to) : p.to?.text || '',
    subject: (envelope ? envelope.subject : p.subject) || '',
    date: (envelope ? envelope.date : p.date) || null,
    html,
    text: stripBase64FromText(plainText),
    attachments,
  };
}

app.get('/api/message', wrap(async req => {
  const dbId = parseDbId(req.query.id);
  if (req.query.id !== undefined && !dbId) throw new Error('ID thư không hợp lệ');

  let normalizedFolder = '';
  let uid = null;
  let expectedValidity = req.query.uidValidity;
  const timing = { folder: null, id: dbId || null, uid: null, source: null, dbHit: false };

  if (dbId && useDb()) {
    const tDb = perfNow();
    const row = await safeDb('getMessageById', () => db.getMessageById(cacheId, dbId));
    timing.dbLookupMs = elapsedMs(tDb);
    if (!row) {
      const error = new Error('Message not found');
      error.code = 'MESSAGE_NOT_FOUND';
      throw error;
    }
    if (row.bodyCached && row.message) {
      if (!row.seen) {
        await safeDb('markSeenOnCacheHit', () => db.markSeen(cacheId, row.folder, row.uidValidity, row.uid));
      }
      timing.folder = folderKey(row.folder);
      timing.uid = row.uid;
      timing.source = 'neon_id';
      timing.dbHit = true;
      timing.htmlBytes = row.message.html?.length || 0;
      timing.textBytes = row.message.text?.length || 0;
      const tokensMeta = buildImgTokensForMessage(row.message.html, {
        folder: timing.folder,
        uidValidity: row.uidValidity,
        uid: row.uid,
      });
      return {
        ...row.message,
        ...(row.seen ? {} : { needsImapSeen: true }),
        ...(tokensMeta || {}),
        _timing: timing,
      };
    }
    normalizedFolder = folderKey(row.folder);
    uid = row.uid;
    expectedValidity = row.uidValidity;
  } else {
    const folder = typeof req.query.folder === 'string' ? req.query.folder.trim() : '';
    uid = parseUid(req.query.uid);
    if (!folder) throw new Error('Thư mục không hợp lệ');
    if (!uid) throw new Error('UID không hợp lệ');
    normalizedFolder = folderKey(folder);

    if (useDb()) {
      const tDb = perfNow();
      const effectiveValidity = expectedValidity ||
        (await safeDb('getFolderMeta', () => db.getFolderMeta(cacheId, normalizedFolder)))?.uidValidity;
      if (effectiveValidity) {
        const cached = await safeDb('getMessageBody', () => db.getMessageBody(cacheId, normalizedFolder, effectiveValidity, uid));
        timing.dbLookupMs = elapsedMs(tDb);
        if (cached) {
          if (!cached.seen) {
            await safeDb('markSeenOnCacheHit', () => db.markSeen(cacheId, normalizedFolder, effectiveValidity, uid));
          }
          timing.folder = normalizedFolder;
          timing.uid = uid;
          timing.source = 'neon_uid';
          timing.dbHit = true;
          timing.htmlBytes = cached.message.html?.length || 0;
          timing.textBytes = cached.message.text?.length || 0;
          const tokensMeta = buildImgTokensForMessage(cached.message.html, {
            folder: normalizedFolder,
            uidValidity: effectiveValidity,
            uid,
          });
          return {
            ...cached.message,
            ...(cached.seen ? {} : { needsImapSeen: true }),
            ...(tokensMeta || {}),
            _timing: timing,
          };
        }
      } else {
        timing.dbLookupMs = elapsedMs(tDb);
      }
    }
  }

  timing.folder = normalizedFolder;
  timing.uid = uid;
  timing.source = 'imap';
  let resolvedUidValidity = expectedValidity || null;
  const content = await withImap(async c => {
    let fetchedContent;
    const tLock = perfNow();
    const lock = await c.getMailboxLock(normalizedFolder, { acquireTimeout: MAILBOX_LOCK_TIMEOUT });
    timing.imapLockMs = elapsedMs(tLock);
    try {
      resolvedUidValidity = checkUidValidity(c.mailbox, expectedValidity);
      const tPreview = perfNow();
      const msg = await c.fetchOne(uid, {
        source: { start: 0, maxLength: messagePreviewBytes },
        size: true,
        envelope: true,
        bodyStructure: true,
        flags: true,
      }, { uid: true });
      timing.imapPreviewMs = elapsedMs(tPreview);
      if (msg) fetchedContent = await readMessageContent(c, uid, msg);
      if (!fetchedContent || (!fetchedContent.source && !fetchedContent.emptyBody)) {
        const error = new Error('Message not found');
        error.code = 'MESSAGE_NOT_FOUND';
        throw error;
      }
      timing.fetchMode = fetchedContent.fetchMode;
      timing.imapBodyMs = fetchedContent.imapBodyMs;
      timing.rawBytes = fetchedContent.rawBytes;
      timing.messageSize = fetchedContent.messageSize;
      if (!msg.flags?.has('\\Seen')) {
        const tSeen = perfNow();
        await c.messageFlagsAdd(uid, ['\\Seen'], { uid: true });
        timing.imapSeenMs = elapsedMs(tSeen);
      } else {
        timing.imapSeenMs = 0;
      }
    } finally { lock.release(); }
    return fetchedContent;
  }, { retry: true, timing });

  const tParse = perfNow();
  const inlineCacheKey = `${normalizedFolder}\0${resolvedUidValidity || ''}\0${uid}`;
  const parsed = await parseSanitizedMessage(content, { cacheKey: inlineCacheKey });
  timing.parseMs = elapsedMs(tParse);
  timing.htmlBytes = parsed.html?.length || 0;
  timing.textBytes = parsed.text?.length || 0;
  if (useDb() && resolvedUidValidity) {
    const tSave = perfNow();
    await safeDb('saveMessageBody', () => db.saveMessageBody(cacheId, normalizedFolder, resolvedUidValidity, uid, parsed, { seen: true }));
    timing.dbSaveMs = elapsedMs(tSave);
  }
  const tokensMeta = buildImgTokensForMessage(parsed.html, {
    folder: normalizedFolder,
    uidValidity: resolvedUidValidity || '',
    uid,
  });
  return { ...parsed, ...(tokensMeta || {}), _timing: timing };
}));

app.post('/api/img-tokens', wrap(async req => {
  const refs = Array.isArray(req.body?.refs)
    ? req.body.refs.filter(r => typeof r === 'string' && VALID_IMG_REF_RE.test(r)).slice(0, 50)
    : [];
  if (!refs.length) return { tokens: {}, expiresAt: Date.now() + IMG_TOKEN_TTL };

  const dbId = parseDbId(req.body?.id);
  let normalizedFolder = '';
  let uid = null;
  let uidValidity = typeof req.body?.uidValidity === 'string' ? req.body.uidValidity : '';

  if (dbId && useDb()) {
    const row = await safeDb('getImgTokenMsgById', () => db.getMessageById(cacheId, dbId));
    if (!row) {
      const error = new Error('Message not found');
      error.code = 'MESSAGE_NOT_FOUND';
      throw error;
    }
    normalizedFolder = folderKey(row.folder);
    uid = row.uid;
    uidValidity = row.uidValidity || '';
  } else {
    const folder = typeof req.body?.folder === 'string' ? req.body.folder.trim() : '';
    uid = parseUid(req.body?.uid);
    if (!folder) throw new Error('Thư mục không hợp lệ');
    if (!uid) throw new Error('UID không hợp lệ');
    normalizedFolder = folderKey(folder);
  }

  const expiresAt = Date.now() + IMG_TOKEN_TTL;
  const tokens = {};
  for (const ref of refs) {
    const tok = signImgToken({ folder: normalizedFolder, uidValidity, uid, ref, expiresAt });
    if (tok) tokens[ref] = tok;
  }
  return { tokens, expiresAt };
}));

function safeAttachmentFilename(raw) {
  const base = String(raw || '').split(/[\\/]/).pop().replace(/[\r\n\0"]/g, '_').trim();
  return base || 'tep-dinh-kem';
}

function safeAttachmentContentType(rawType) {
  const type = String(rawType || '').toLowerCase().split(';')[0].trim();
  const unsafe = new Set([
    'text/html',
    'application/xhtml+xml',
    'image/svg+xml',
    'text/javascript',
    'application/javascript',
    'application/x-javascript',
  ]);
  if (!type || unsafe.has(type) || !/^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/.test(type)) {
    return 'application/octet-stream';
  }
  return type;
}

app.get('/api/attachment', async (req, res) => {
  try {
    const dbId = parseDbId(req.query.id);
    if (req.query.id !== undefined && !dbId) {
      return res.status(400).json({ error: 'ID thư không hợp lệ' });
    }
    const requestedPart = req.query.part !== undefined ? String(req.query.part).trim() : '';
    const requestedName = req.query.name !== undefined ? String(req.query.name).trim() : '';
    if (requestedPart && !validMimePart(requestedPart)) {
      return res.status(400).json({ error: 'Phần tệp đính kèm không hợp lệ' });
    }
    if (requestedName && (requestedName.length > 255 || /[\r\n\0]/.test(requestedName))) {
      return res.status(400).json({ error: 'Tên tệp đính kèm không hợp lệ' });
    }
    if (!requestedPart && !requestedName) {
      return res.status(400).json({ error: 'Thiếu thông tin tệp đính kèm' });
    }

    let normalizedFolder = '';
    let uid = null;
    let expectedValidity = req.query.uidValidity;
    if (dbId && useDb()) {
      const row = await safeDb('getAttachmentMessageById', () => db.getMessageById(cacheId, dbId));
      if (!row) return res.status(404).json({ error: 'Không tìm thấy thư.' });
      normalizedFolder = folderKey(row.folder);
      uid = row.uid;
      expectedValidity = row.uidValidity;
    } else {
      const folder = typeof req.query.folder === 'string' ? req.query.folder.trim() : '';
      uid = parseUid(req.query.uid);
      if (!folder) return res.status(400).json({ error: 'Thư mục không hợp lệ' });
      if (!uid) return res.status(400).json({ error: 'UID không hợp lệ' });
      normalizedFolder = folderKey(folder);
    }

    await withImap(async c => {
      const lock = await c.getMailboxLock(normalizedFolder, { acquireTimeout: MAILBOX_LOCK_TIMEOUT });
      try {
        checkUidValidity(c.mailbox, expectedValidity);
        const msg = await c.fetchOne(uid, { bodyStructure: true }, { uid: true });
        if (!msg?.bodyStructure) {
          const err = new Error('Message not found');
          err.code = 'MESSAGE_NOT_FOUND';
          throw err;
        }
        const inspected = inspectBodyStructure(msg.bodyStructure);
        let entry = requestedPart ? inspected?.allParts.get(requestedPart) : null;
        if (!entry && requestedName && inspected) {
          entry = inspected.attachments.find(a => a.part && a.filename === requestedName) || null;
        }
        if (!entry?.part) {
          const err = new Error('Attachment not found');
          err.code = 'ATTACHMENT_NOT_FOUND';
          throw err;
        }
        if (entry.size != null && entry.size > MAX_ATTACHMENT_DOWNLOAD_BYTES) {
          const err = new Error('Attachment too large');
          err.code = 'ATTACHMENT_TOO_LARGE';
          throw err;
        }
        const dl = await c.download(uid, entry.part, {
          uid: true,
          chunkSize: 512 * 1024,
          maxBytes: MAX_ATTACHMENT_DOWNLOAD_BYTES,
        });
        if (!dl?.content) {
          const err = new Error('Attachment not found');
          err.code = 'ATTACHMENT_NOT_FOUND';
          throw err;
        }

        const filename = safeAttachmentFilename(entry.filename || requestedName || dl.meta?.filename);
        const asciiFallback = filename.replace(/[^\x20-\x7E]/g, '_') || 'attachment';
        const contentType = safeAttachmentContentType(entry.type || dl.meta?.contentType);
        res.set('Content-Type', contentType);
        res.set('Content-Disposition', `attachment; filename="${asciiFallback}"; filename*=UTF-8''${encodeURIComponent(filename)}`);
        res.set('X-Content-Type-Options', 'nosniff');
        res.set('Content-Security-Policy', "default-src 'none'; sandbox");
        if (typeof res.on === 'function') {
          res.on('close', () => {
            if (!res.writableEnded && typeof dl.content.destroy === 'function') dl.content.destroy();
          });
        }
        await pipeline(dl.content, res);
      } finally {
        lock.release();
      }
    }, { retry: false });
  } catch (error) {
    if (res.headersSent) {
      if (typeof res.end === 'function') res.end();
      return;
    }
    if (error.code === 'MAILBOX_CHANGED') {
      return res.status(409).json({ error: 'Hộp thư đã thay đổi. Hãy làm mới danh sách.' });
    }
    if (error.code === 'MESSAGE_NOT_FOUND' || error.code === 'ATTACHMENT_NOT_FOUND') {
      return res.status(404).json({ error: 'Không tìm thấy tệp đính kèm.' });
    }
    if (error.code === 'ATTACHMENT_TOO_LARGE') {
      return res.status(413).json({ error: 'Tệp đính kèm vượt quá giới hạn tải 20 MB.' });
    }
    if (['ETIMEOUT', 'ETIMEDOUT', 'CONNECT_TIMEOUT', 'GREETING_TIMEOUT', 'LockTimeout'].includes(error.code)) {
      return res.status(504).json({ error: 'Máy chủ thư phản hồi quá chậm. Hãy thử lại.' });
    }
    console.error('Attachment download failed:', { code: error?.code, message: error?.message });
    res.status(400).json({ error: 'Không tải được tệp đính kèm.' });
  }
});

app.post('/api/seen', wrap(async req => {
  const folder = typeof req.body?.folder === 'string' ? req.body.folder.trim() : '';
  const uid = parseUid(req.body?.uid);
  if (!folder) throw new Error('Thư mục không hợp lệ');
  if (!uid) throw new Error('UID không hợp lệ');
  const normalizedFolder = folderKey(folder);
  let resolvedUidValidity = req.body?.uidValidity || null;
  await withImap(async c => {
    const lock = await c.getMailboxLock(normalizedFolder, { acquireTimeout: MAILBOX_LOCK_TIMEOUT });
    try {
      resolvedUidValidity = checkUidValidity(c.mailbox, req.body?.uidValidity);
      await c.messageFlagsAdd(uid, ['\\Seen'], { uid: true });
    } finally {
      lock.release();
    }
  }, { retry: true });
  if (useDb() && resolvedUidValidity) {
    await safeDb('markSeen', () => db.markSeen(cacheId, normalizedFolder, resolvedUidValidity, uid));
  }
  return { ok: true };
}));

app.post('/api/sync', wrap(async req => {
  const rawFolder = typeof req.body?.folder === 'string' && req.body.folder.trim()
    ? req.body.folder.trim() : 'INBOX';
  if (!useDb()) return { ok: true, synced: false };
  const normalizedFolder = folderKey(rawFolder);
  const backfillEnvelopes = Boolean(req.body?.backfillEnvelopes);
  const syncBodies = Boolean(req.body?.syncBodies);
  const skipDelta = Boolean(req.body?.skipDelta);
  const timing = { folder: normalizedFolder, backfillEnvelopes, syncBodies, skipDelta };

  let meta = await safeDb('getFolderMetaForSync', () => db.getFolderMeta(cacheId, normalizedFolder));
  let result = null;
  if (!skipDelta || !meta?.syncedAt) {
    const tDelta = perfNow();
    result = await syncFolderFromImap(rawFolder);
    meta = await safeDb('getFolderMetaAfterDelta', () => db.getFolderMeta(cacheId, normalizedFolder));
    timing.deltaMs = elapsedMs(tDelta);
  } else {
    result = {
      uidValidity: meta.uidValidity,
      total: meta.total,
      changed: false,
      syncedAt: meta.syncedAt,
      fullySynced: meta.fullySynced,
    };
  }

  let fullySynced = Boolean(meta?.fullySynced);
  if (backfillEnvelopes && meta?.uidValidity && !fullySynced) {
    const tBackfill = perfNow();
    const bf = await backfillOlderEnvelopes(rawFolder, meta);
    timing.backfillMs = elapsedMs(tBackfill);
    fullySynced = bf.fullySynced;
    if (bf.backfilledCount > 0) result.changed = true;
  }

  let syncedBodies = 0;
  let remainingBodies = 0;
  if (syncBodies && meta?.uidValidity) {
    const tBodies = perfNow();
    const bodyRes = await syncBodiesBatch(rawFolder, meta.uidValidity, SYNC_BODY_BATCH_SIZE);
    timing.bodiesMs = elapsedMs(tBodies);
    syncedBodies = bodyRes.syncedBodies;
    remainingBodies = bodyRes.remainingBodies;
  }

  timing.syncedBodies = syncedBodies;
  timing.remainingBodies = remainingBodies;
  timing.fullySynced = fullySynced;

  return {
    ok: true,
    synced: true,
    ...result,
    fullySynced,
    syncedBodies,
    remainingBodies,
    _timing: timing,
  };
}));

app.post('/api/delete', wrap(async req => {
  const folder = typeof req.body?.folder === 'string' ? req.body.folder.trim() : '';
  const uid = parseUid(req.body?.uid);
  if (!folder) throw new Error('Thư mục không hợp lệ');
  if (!uid) throw new Error('UID không hợp lệ');
  const normalizedFolder = folderKey(folder);
  let resolvedUidValidity = req.body?.uidValidity || null;
  await withImap(async c => {
    const lock = await c.getMailboxLock(normalizedFolder, { acquireTimeout: MAILBOX_LOCK_TIMEOUT });
    try {
      resolvedUidValidity = checkUidValidity(c.mailbox, req.body.uidValidity);
      if (!await c.messageDelete(uid, { uid: true })) throw new Error('Không thể xóa thư');
    } finally { lock.release(); }
  });
  if (useDb() && resolvedUidValidity) {
    await safeDb('deleteMessage', () => db.deleteMessage(cacheId, normalizedFolder, resolvedUidValidity, uid));
  }
  return { ok: true };
}));

function parseComposePayload(rawBody) {
  const to = typeof rawBody?.to === 'string' ? rawBody.to.trim() : '';
  if (!to || to.length > 1000 || /[\r\n\0]/.test(to)) {
    throw new Error('Địa chỉ người nhận không hợp lệ.');
  }
  const subject = rawBody?.subject == null ? '' : rawBody.subject;
  if (typeof subject !== 'string' || /[\r\n\0]/.test(subject)) {
    throw new Error('Tiêu đề thư không hợp lệ.');
  }
  const body = rawBody?.body == null ? '' : rawBody.body;
  if (typeof body !== 'string') {
    throw new Error('Nội dung thư không hợp lệ.');
  }
  const attachments = rawBody?.attachments;
  const canonicalAttachments = [];
  const mailAttachments = [];
  if (attachments !== undefined) {
    if (!Array.isArray(attachments) || attachments.length > MAX_ATTACHMENT_COUNT) {
      throw new Error('Danh sách tệp đính kèm không hợp lệ.');
    }
    let totalBytes = 0;
    for (const attachment of attachments) {
      if (!attachment || typeof attachment.filename !== 'string' ||
          !attachment.filename.trim() || attachment.filename.length > 255 ||
          /[\r\n\0]/.test(attachment.filename) || typeof attachment.content !== 'string' ||
          !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(attachment.content)) {
        throw new Error('Tệp đính kèm không hợp lệ.');
      }
      const padding = attachment.content.endsWith('==') ? 2 : attachment.content.endsWith('=') ? 1 : 0;
      const size = Math.floor(attachment.content.length * 3 / 4) - padding;
      totalBytes += size;
      if (totalBytes > MAX_ATTACHMENT_BYTES) {
        throw new Error('Tổng dung lượng tệp đính kèm tối đa là 3 MB.');
      }
      const filename = attachment.filename.split(/[\\/]/).pop().trim();
      if (!filename) throw new Error('Tên tệp đính kèm không hợp lệ.');
      const file = { filename, content: Buffer.from(attachment.content, 'base64') };
      let contentType = '';
      if (typeof attachment.contentType === 'string' &&
          /^[A-Za-z0-9!#$&^_.+-]+\/[A-Za-z0-9!#$&^_.+-]+$/.test(attachment.contentType)) {
        contentType = attachment.contentType;
        file.contentType = contentType;
      }
      canonicalAttachments.push({ filename, content: attachment.content, contentType });
      mailAttachments.push(file);
    }
  }
  return {
    canonical: { to, subject, body, attachments: canonicalAttachments },
    mailAttachments,
  };
}

function createMessageId() {
  return `<${crypto.randomUUID()}@${MESSAGE_ID_HOST}>`;
}

function signSentCopy({ messageId, date, to, subject, body, attachments }) {
  if (!sentCopyKey) throw new Error('Mailbox configuration unavailable');
  const hmac = crypto.createHmac('sha256', sentCopyKey);
  hmac.update(JSON.stringify(['v1', messageId, date, to, subject, body]));
  hmac.update('\0');
  for (const file of attachments) {
    hmac.update(JSON.stringify([file.filename, file.contentType || '']));
    hmac.update('\0');
    hmac.update(file.content);
    hmac.update('\0');
  }
  return hmac.digest('base64url');
}

function verifySentCopy(record, proof) {
  if (!sentCopyKey || typeof proof !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(proof)) {
    return false;
  }
  const expected = signSentCopy(record);
  return crypto.timingSafeEqual(Buffer.from(proof), Buffer.from(expected));
}

async function compileMimeMessage({ from, to, subject, body, mailAttachments, messageId, date }) {
  const info = await nodemailer.createTransport({ streamTransport: true, buffer: true, newline: 'windows' })
    .sendMail({
      from,
      to,
      subject,
      text: body,
      attachments: mailAttachments,
      messageId,
      date: new Date(date),
    });
  return { raw: info.message, envelope: info.envelope };
}

function classifySaveError(error) {
  const code = String(error?.serverResponseCode || error?.code || '').toUpperCase();
  const text = String(error?.responseText || error?.message || '').toUpperCase();
  if (code.includes('OVERQUOTA') || code.includes('QUOTA') || text.includes('OVERQUOTA')) {
    return 'quota_exceeded';
  }
  if (code.includes('APPENDLIMIT') || code.includes('TOOBIG')) {
    return 'message_too_large';
  }
  return 'imap_error';
}

async function attemptSaveToSent({ raw, messageId, date, checkExisting }) {
  const reused = Boolean(imap && imap.usable);
  let client = await connectForCurrentCredentials();
  imapActiveOps++;
  try {
    let folders;
    try {
      folders = await client.list();
    } catch (error) {
      if (!reused || !isStaleImapError(client, error)) throw error;
      discardImap(client);
      client = await connectForCurrentCredentials();
      folders = await client.list();
    }
    const destination = sentFolderFromList(folders);
    if (!destination) {
      console.error('Sent folder not found when saving sent message:', {
        folders: folders.map(f => ({ path: f.path, specialUse: f.specialUse, flags: [...(f.flags || [])] })),
      });
      return { saved: false, reason: 'sent_folder_not_found', retryable: false };
    }
    try {
      const sentDate = new Date(date);
      if (checkExisting) {
        const lock = await client.getMailboxLock(destination, { acquireTimeout: MAILBOX_LOCK_TIMEOUT });
        try {
          const existing = await client.search({ header: { 'message-id': messageId } }, { uid: true });
          if (Array.isArray(existing) && existing.length > 0) {
            return { saved: true, sentFolder: destination, alreadySaved: true, uid: existing[0] };
          }
          const result = await client.append(destination, raw, ['\\Seen'], sentDate);
          return result
            ? { saved: true, sentFolder: destination, uid: result.uid || null, uidValidity: result.uidValidity?.toString() ?? null }
            : { saved: false, reason: 'imap_error', retryable: true };
        } finally {
          lock.release();
        }
      }
      const result = await client.append(destination, raw, ['\\Seen'], sentDate);
      return result
        ? { saved: true, sentFolder: destination, uid: result.uid || null, uidValidity: result.uidValidity?.toString() ?? null }
        : { saved: false, reason: 'imap_error', retryable: true };
    } catch (error) {
      if (isStaleImapError(client, error)) discardImap(client);
      throw error;
    }
  } finally {
    imapActiveOps = Math.max(0, imapActiveOps - 1);
    imapLastActivityAt = Date.now();
  }
}

async function saveMessageToSent({
  raw,
  messageId,
  date,
  initialCheckExisting = false,
  inlineRetry = false,
  deadlineMs = 0,
}) {
  const startedAt = Date.now();
  let deadlineHit = false;
  let retryDelayTimer = null;
  let deadlineTimer = null;

  const clearRetryDelay = () => {
    if (retryDelayTimer) {
      clearTimeout(retryDelayTimer);
      retryDelayTimer = null;
    }
  };

  const run = async () => {
    let checkExisting = initialCheckExisting;
    const maxAttempts = inlineRetry ? 2 : 1;
    let lastReason = 'imap_error';
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      if (deadlineHit) return { saved: false, reason: 'imap_timeout' };
      try {
        const outcome = await attemptSaveToSent({ raw, messageId, date, checkExisting });
        if (outcome.saved) return outcome;
        lastReason = outcome.reason || 'imap_error';
        if (!outcome.retryable) return { saved: false, reason: lastReason };
      } catch (error) {
        lastReason = classifySaveError(error);
        console.error('Failed to save sent message via IMAP:', {
          attempt,
          port: preferredImapPort,
          reason: lastReason,
          code: error?.code,
          responseStatus: error?.responseStatus,
          serverResponseCode: error?.serverResponseCode,
          message: error?.message,
        });
      }
      if (!inlineRetry || attempt > 0 || deadlineHit ||
          lastReason === 'quota_exceeded' || lastReason === 'message_too_large' ||
          Date.now() - startedAt >= SAVE_SENT_INLINE_BUDGET_MS) {
        break;
      }
      checkExisting = true;
      await new Promise(resolve => {
        retryDelayTimer = setTimeout(() => {
          retryDelayTimer = null;
          resolve();
        }, SAVE_SENT_INLINE_RETRY_DELAY_MS);
      });
    }
    return { saved: false, reason: deadlineHit ? 'imap_timeout' : lastReason };
  };

  const runPromise = run().finally(() => {
    clearRetryDelay();
    if (deadlineTimer) {
      clearTimeout(deadlineTimer);
      deadlineTimer = null;
    }
  });
  runPromise.catch(() => {});

  if (!(deadlineMs > 0)) return runPromise;

  const deadlinePromise = new Promise(resolve => {
    deadlineTimer = setTimeout(() => {
      deadlineTimer = null;
      deadlineHit = true;
      clearRetryDelay();
      resolve({ saved: false, reason: 'imap_timeout' });
    }, deadlineMs);
  });

  return Promise.race([runPromise, deadlinePromise]);
}

async function saveSentCopyToDb({ from, canonical, date, outcome }) {
  if (!useDb() || !outcome?.sentFolder || !Number.isSafeInteger(outcome.uid)) return;
  const sentFolder = folderKey(outcome.sentFolder);
  const uidValidity = outcome.uidValidity ||
    (await safeDb('getSentFolderMeta', () => db.getFolderMeta(cacheId, sentFolder)))?.uidValidity;
  if (!uidValidity) return;
  await safeDb('saveSentToDb', () => db.saveMessageBody(cacheId, sentFolder, uidValidity, outcome.uid, {
    from,
    to: canonical.to,
    subject: canonical.subject,
    date,
    html: null,
    text: canonical.body,
    attachments: canonical.attachments.map(a => a.filename),
  }, { seen: true }));
  if (!outcome.alreadySaved) {
    await safeDb('incrementSentTotal', () => db.incrementFolderTotal(cacheId, sentFolder, 1));
  }
}

app.post('/api/send', wrap(async req => {
  const c = need();
  const { canonical, mailAttachments } = parseComposePayload(req.body);
  const messageId = createMessageId();
  const date = new Date().toISOString();
  const message = await compileMimeMessage({
    from: c.user,
    ...canonical,
    mailAttachments,
    messageId,
    date,
  });
  const proof = signSentCopy({ messageId, date, ...canonical });
  const t = nodemailer.createTransport({ host: HOST, port: 465, secure: true, auth: { user: c.user, pass: c.pass } });
  await t.sendMail({ raw: message.raw, envelope: message.envelope });
  const outcome = await saveMessageToSent({
    raw: message.raw,
    messageId,
    date,
    initialCheckExisting: false,
    inlineRetry: true,
    deadlineMs: SAVE_SENT_INLINE_DEADLINE_MS,
  });
  if (outcome.saved) {
    await saveSentCopyToDb({ from: c.user, canonical, date, outcome });
    return { ok: true, saved: true, sentFolder: outcome.sentFolder };
  }
  return {
    ok: true,
    saved: false,
    reason: outcome.reason || 'imap_error',
    pendingCopy: { messageId, date, proof },
  };
}));

app.post('/api/save-sent', wrap(async req => {
  const c = need();
  const { canonical, mailAttachments } = parseComposePayload(req.body);
  const messageId = req.body?.messageId;
  const date = req.body?.date;
  const proof = req.body?.proof;
  if (typeof messageId !== 'string' || messageId.length > 255 || !MESSAGE_ID_PATTERN.test(messageId) ||
      typeof date !== 'string' || !Number.isFinite(Date.parse(date)) || new Date(date).toISOString() !== date ||
      !verifySentCopy({ messageId, date, ...canonical }, proof)) {
    const error = new Error('Bản sao thư không hợp lệ.');
    error.code = 'INVALID_SENT_COPY';
    throw error;
  }
  const message = await compileMimeMessage({
    from: c.user,
    ...canonical,
    mailAttachments,
    messageId,
    date,
  });
  const outcome = await saveMessageToSent({
    raw: message.raw,
    messageId,
    date,
    initialCheckExisting: true,
    inlineRetry: false,
  });
  if (outcome.saved) {
    await saveSentCopyToDb({ from: c.user, canonical, date, outcome });
    return {
      ok: true,
      saved: true,
      sentFolder: outcome.sentFolder,
      ...(outcome.alreadySaved ? { alreadySaved: true } : {}),
    };
  }
  return {
    ok: true,
    saved: false,
    reason: outcome.reason || 'imap_error',
  };
}));

app.use('/api', (error, req, res, next) => {
  if (res.headersSent) return next(error);
  const status = error.type === 'entity.too.large' ? 413 : 400;
  res.status(status).json({ error: 'Yêu cầu không hợp lệ' });
});

app.listen(PORT, '127.0.0.1', () => console.log(`Mở http://localhost:${PORT}`));
