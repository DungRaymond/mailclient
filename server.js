const express = require('express');
const path = require('path');
const { ImapFlow } = require('imapflow');
const { simpleParser } = require('mailparser');
const nodemailer = require('nodemailer');
const sanitizeHtml = require('./generated/sanitize-html.cjs');
const crypto = require('crypto');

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
const LOGIN_WINDOW = 15 * 60 * 1000;
const LOGIN_LIMIT = 5;
let imap = null;
let imapConnect = null;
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
const MAILBOX_LOCK_TIMEOUT = 8_000;
const MAX_ATTACHMENT_BYTES = 3 * 1024 * 1024;
const MAX_ATTACHMENT_COUNT = 10;
const folderKey = folder => /^inbox$/i.test(folder) ? 'INBOX' : folder;
const MAX_UID = 0xffffffff;
const parseUid = value => {
  const uid = Number(value);
  return (typeof value === 'string' || typeof value === 'number') &&
    /^[0-9]+$/.test(String(value)) && uid > 0 && uid <= MAX_UID ? uid : null;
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

const wrap = fn => async (req, res) => {
  try { res.json(await fn(req)); }
  catch (error) {
    if (error.code === 'MAILBOX_CHANGED') {
      return res.status(409).json({ error: 'Hộp thư đã thay đổi. Hãy làm mới danh sách.' });
    }
    if (error.code === 'MESSAGE_NOT_FOUND') {
      return res.status(404).json({ error: 'Không tìm thấy thư.' });
    }
    if (['ETIMEOUT', 'ETIMEDOUT', 'CONNECT_TIMEOUT', 'GREETING_TIMEOUT', 'LockTimeout'].includes(error.code)) {
      return res.status(504).json({ error: 'Máy chủ thư phản hồi quá chậm. Hãy thử lại.' });
    }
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

async function connectImap(c, endpoint) {
  const client = new ImapFlow({
    host: HOST,
    ...endpoint,
    auth: { user: c.user, pass: c.pass },
    logger: false,
    // The app reads on demand; a shared connection does not need to enter IDLE.
    disableAutoIdle: true,
    connectionTimeout: IMAP_TIMEOUT,
    socketTimeout: IMAP_TIMEOUT,
  });
  const discardIfCurrent = () => {
    if (imap === client) {
      imap = null;
      preferredImapPort = endpoint.port === 143 ? 993 : 143;
    }
  };
  client.on('error', discardIfCurrent);
  client.on('close', discardIfCurrent);
  try {
    await client.connect();
    if (!client.usable) throw new Error('Kết nối IMAP không sẵn sàng');
    return client;
  } catch (error) {
    closeImap(client);
    throw error;
  }
}
function closeImap(client) {
  if (!client) return;
  if (client.usable) client.logout().catch(() => client.close());
  else client.close();
}
function connectForCurrentCredentials() {
  const current = need();
  if (imap && imap.usable) return Promise.resolve(imap);
  if (imapConnect) return imapConnect;
  const promise = (async () => {
    const endpoints = [
      ...IMAP_ENDPOINTS.filter(endpoint => endpoint.port === preferredImapPort),
      ...IMAP_ENDPOINTS.filter(endpoint => endpoint.port !== preferredImapPort),
    ];
    let lastError;
    for (const endpoint of endpoints) {
      try {
        const client = await connectImap(current, endpoint);
        preferredImapPort = endpoint.port;
        const previous = imap;
        imap = client;
        if (previous && previous !== client) closeImap(previous);
        return client;
      } catch (error) {
        lastError = error;
        preferredImapPort = endpoint.port === 143 ? 993 : 143;
      }
    }
    throw lastError;
  })();
  imapConnect = promise;
  promise.then(() => {
    if (imapConnect === promise) imapConnect = null;
  }, () => {
    if (imapConnect === promise) imapConnect = null;
  });
  return promise;
}
async function withImap(fn) {
  return fn(await connectForCurrentCredentials());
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
const maxDisplayPartBytes = 1024 * 1024;
const inlineImage = /^data:image\/(?:png|jpeg|gif|webp|avif|bmp|x-icon|vnd\.microsoft\.icon);base64,[a-z0-9+/]+={0,2}$/i;
const mailHtmlOptions = {
  allowedTags: [...sanitizeHtml.defaults.allowedTags, 'img', 'font'],
  allowedAttributes: {
    a: ['href', 'name', 'target', 'rel'],
    img: ['src', 'alt', 'width', 'height'],
    '*': ['style'],
  },
  allowedSchemes: ['http', 'https', 'mailto'],
  allowedSchemesByTag: { img: ['https', 'data'] },
  transformTags: {
    a: (tagName, attribs) => ({
      tagName,
      attribs: { ...attribs, target: '_blank', rel: 'noopener noreferrer' },
    }),
    img: (tagName, attribs) => {
      const source = attribs.src?.trim();
      if (source && /^(?:https?:)?\/\//i.test(source)) {
        attribs.src = /^\/\//.test(source) ? `https:${source}` : source.replace(/^http:/i, 'https:');
      } else if (source && inlineImage.test(source)) {
        attribs.src = source;
      } else {
        delete attribs.src;
      }
      return { tagName, attribs };
    },
  },
};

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

app.get('/api/folders', wrap(() => withImap(async client => (await client.list()).map(folder => folder.path))));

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

async function readList(c, folder, { page, before, expectedValidity, dateCriteria }) {
  const lock = await c.getMailboxLock(folder);
  try {
    let total = c.mailbox.exists;
    const uidValidity = checkUidValidity(c.mailbox, expectedValidity);
    let messages;
    let hasOlder;
    if (dateCriteria || before !== null) {
      const criteria = dateCriteria || (before > 1 ? { uid: `1:${before - 1}` } : null);
      const uids = total && criteria ? await c.search(criteria, { uid: true }) : [];
      if (!Array.isArray(uids)) throw new Error('IMAP UID search failed');
      if (dateCriteria) total = uids.length;
      const eligible = dateCriteria && before !== null ? uids.filter(uid => uid < before) : uids;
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
        items.push({
          uid: message.uid,
          seen: message.flags.has('\\Seen'),
          from: fmtAddr(message.envelope?.from),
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

app.get('/api/list', wrap(req => {
  const folder = req.query.folder || 'INBOX';
  const page = Number(req.query.page || 0);
  const before = parseUid(req.query.before);
  const dateFrom = parseCalendarDate(req.query.dateFrom);
  const dateTo = parseCalendarDate(req.query.dateTo);
  if (typeof folder !== 'string' || !Number.isSafeInteger(page) || page < 0 ||
      (req.query.before !== undefined && before === null) ||
      (req.query.dateFrom !== undefined && !dateFrom) ||
      (req.query.dateTo !== undefined && !dateTo) ||
      (dateFrom && dateTo && dateFrom > dateTo)) {
    throw new Error('Thư mục hoặc trang không hợp lệ');
  }
  return withImap(client => readList(client, folderKey(folder), {
    page,
    before,
    expectedValidity: req.query.uidValidity,
    dateCriteria: dateFrom || dateTo ? sentDateCriteria(dateFrom, dateTo) : null,
  }));
}));

function detachableParts(structure) {
  if (structure?.type !== 'multipart/mixed' || !structure.childNodes || structure.childNodes.length < 2) return null;
  const [display, ...files] = structure.childNodes;
  if (!/^[1-9]\d*(?:\.[1-9]\d*)*$/.test(display.part || '') ||
      !['text/plain', 'text/html', 'multipart/alternative', 'multipart/related'].includes(display.type) ||
      display.disposition === 'attachment' ||
      (display.size != null && display.size > maxDisplayPartBytes) ||
      files.some(file => file.disposition !== 'attachment' || file.id ||
        file.childNodes?.length || file.type?.startsWith('message/'))) return null;
  return { display, files };
}

async function readMessageContent(client, uid, message) {
  if (message.source && message.source.length === message.size) return { source: message.source };

  const parts = detachableParts(message.bodyStructure);
  if (parts && message.envelope) {
    const part = parts.display.part;
    const header = `${part}.mime`;
    const result = await client.fetchOne(uid, {
      bodyParts: [header, { key: part, start: 0, maxLength: maxDisplayPartBytes + 1 }],
    }, { uid: true });
    const mime = result?.bodyParts?.get(header);
    const body = result?.bodyParts?.get(part);
    if (mime?.length && body && body.length <= maxDisplayPartBytes) {
      // Parse the display part with its original MIME headers, including the
      // charset and any nested inline images, without fetching separate files.
      const headers = Buffer.from(mime.toString('latin1').trimEnd(), 'latin1');
      const source = Buffer.concat([
        Buffer.from('MIME-Version: 1.0\r\n'), headers, Buffer.from('\r\n\r\n'), body,
      ]);
      return {
        source,
        envelope: message.envelope,
        attachments: parts.files.map(file => file.dispositionParameters?.filename || file.parameters?.name || 'tệp'),
      };
    }
  }
  const full = await client.fetchOne(uid, { source: true }, { uid: true });
  return { source: full?.source };
}

app.get('/api/message', wrap(req => withImap(async c => {
  const uid = parseUid(req.query.uid);
  if (!uid) throw new Error('UID không hợp lệ');
  let content;
  const lock = await c.getMailboxLock(req.query.folder, { acquireTimeout: MAILBOX_LOCK_TIMEOUT });
  try {
    checkUidValidity(c.mailbox, req.query.uidValidity);
    const msg = await c.fetchOne(uid, {
      source: { start: 0, maxLength: messagePreviewBytes },
      size: true,
      envelope: true,
      bodyStructure: true,
      flags: true,
    }, { uid: true });
    if (msg) content = await readMessageContent(c, uid, msg);
    if (!content?.source) {
      const error = new Error('Message not found');
      error.code = 'MESSAGE_NOT_FOUND';
      throw error;
    }
    if (!msg.flags?.has('\\Seen')) {
      await c.messageFlagsAdd(uid, ['\\Seen'], { uid: true });
    }
  } finally { lock.release(); }
  const p = await simpleParser(content.source);
  const html = p.html ? sanitizeHtml(p.html, mailHtmlOptions) : null;
  const envelope = content.envelope;
  return {
    from: envelope ? fmtAddr(envelope.from) : p.from?.text || '',
    to: envelope ? fmtAddr(envelope.to) : p.to?.text || '',
    subject: (envelope ? envelope.subject : p.subject) || '',
    date: (envelope ? envelope.date : p.date) || null,
    html, text: p.text || '',
    attachments: (p.attachments || []).map(a => a.filename || 'tệp').concat(content.attachments || []),
  };
})));

app.post('/api/delete', wrap(req => withImap(async c => {
  const uid = parseUid(req.body?.uid);
  if (!uid) throw new Error('UID không hợp lệ');
  const lock = await c.getMailboxLock(req.body.folder);
  try {
    checkUidValidity(c.mailbox, req.body.uidValidity);
    if (!await c.messageDelete(uid, { uid: true })) throw new Error('Không thể xóa thư');
    return { ok: true };
  } finally { lock.release(); }
})));

app.post('/api/send', wrap(async req => {
  const c = need();
  const attachments = req.body.attachments;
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
      if (typeof attachment.contentType === 'string' &&
          /^[A-Za-z0-9!#$&^_.+-]+\/[A-Za-z0-9!#$&^_.+-]+$/.test(attachment.contentType)) {
        file.contentType = attachment.contentType;
      }
      mailAttachments.push(file);
    }
  }
  const info = await nodemailer.createTransport({ streamTransport: true, buffer: true, newline: 'windows' })
    .sendMail({ from: c.user, to: req.body.to, subject: req.body.subject, text: req.body.body, attachments: mailAttachments });
  const message = { raw: info.message, envelope: info.envelope };
  const t = nodemailer.createTransport({ host: HOST, port: 465, secure: true, auth: { user: c.user, pass: c.pass } });
  await t.sendMail({ raw: message.raw, envelope: message.envelope });
  try {
    const client = await connectForCurrentCredentials();
    const destination = sentFolderFromList(await client.list());
    if (!destination) return { ok: true, saved: false };
    const result = await client.append(destination, message.raw, ['\\Seen']);
    return { ok: true, saved: Boolean(result), sentFolder: destination };
  } catch {
    return { ok: true, saved: false };
  }
}));

app.use('/api', (error, req, res, next) => {
  if (res.headersSent) return next(error);
  const status = error.type === 'entity.too.large' ? 413 : 400;
  res.status(status).json({ error: 'Yêu cầu không hợp lệ' });
});

app.listen(PORT, '127.0.0.1', () => console.log(`Mở http://localhost:${PORT}`));
