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
const validPin = pin => typeof pin === 'string' && /^[0-9]{8,16}$/.test(pin);
const hashPin = pin => crypto.createHash('sha256').update(pin).digest();
const PIN_HASH = validPin(process.env.EMAIL_LOGIN_PIN) ? hashPin(process.env.EMAIL_LOGIN_PIN) : null;
const LOGIN_WINDOW = 15 * 60 * 1000;
const LOGIN_LIMIT = 5;
let imap = null;
let imapConnect = null;
const sessions = new Map();
const SESSION_TTL = 8 * 60 * 60 * 1000;
const secureCookie = process.env.NODE_ENV === 'production';
const COOKIE = secureCookie ? '__Host-mail_session' : 'mail_session';
const cookieOptions = { httpOnly: true, sameSite: 'strict', secure: secureCookie, path: '/' };
let failedLogins = [];

const app = express();
app.use('/api', (req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });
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
  catch { res.status(400).json({ error: 'Yêu cầu không thành công' }); }
};
function sessionToken(req) {
  const pair = (req.headers.cookie || '').split(';').map(s => s.trim()).find(s => s.startsWith(COOKIE + '='));
  try { return pair ? decodeURIComponent(pair.slice(COOKIE.length + 1)) : ''; } catch { return ''; }
}
function session(req) {
  const token = sessionToken(req), value = sessions.get(token);
  if (!value) return null;
  if (value.expires <= Date.now()) { sessions.delete(token); return null; }
  return value;
}
function requireSession(req, res, next) {
  if (!session(req)) return res.status(401).json({ error: 'Phiên đăng nhập đã hết hạn' });
  next();
}
function issueSession(req, res) {
  const now = Date.now();
  for (const [key, value] of sessions) if (value.expires <= now) sessions.delete(key);
  sessions.delete(sessionToken(req));
  while (sessions.size >= 100) sessions.delete(sessions.keys().next().value);
  const token = crypto.randomBytes(32).toString('base64url');
  sessions.set(token, { expires: now + SESSION_TTL });
  res.cookie(COOKIE, token, { ...cookieOptions, maxAge: SESSION_TTL });
}
function need() { if (!creds) throw new Error('Mailbox configuration unavailable'); return creds; }

async function connectImap(c) {
  const client = new ImapFlow({ host: HOST, port: 993, secure: true, auth: { user: c.user, pass: c.pass }, logger: false });
  const discardIfCurrent = () => {
    if (imap === client) imap = null;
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
  const promise = connectImap(current).then(client => {
    const previous = imap;
    imap = client;
    if (previous && previous !== client) closeImap(previous);
    return client;
  });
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
  res.json({ ok: true });
});

app.use('/api', requireSession, express.json({ limit: '2mb' }));
app.get('/api/session', (req, res) => res.json({ authenticated: true }));
app.post('/api/logout', (req, res) => {
  sessions.delete(sessionToken(req));
  res.clearCookie(COOKIE, cookieOptions);
  res.json({ ok: true });
});

app.get('/api/folders', wrap(() => withImap(async c => (await c.list()).map(f => f.path))));

app.get('/api/list', wrap(req => withImap(async c => {
  const folder = req.query.folder || 'INBOX';
  const page = Number(req.query.page || 0);
  const lock = await c.getMailboxLock(folder);
  try {
    const total = c.mailbox.exists;
    const end = total - page * 30;
    if (end < 1) return { total, items: [] };
    const start = Math.max(1, end - 29);
    const items = [];
    for await (const m of c.fetch(`${start}:${end}`, { uid: true, flags: true, envelope: true })) {
      items.push({
        uid: m.uid,
        seen: m.flags.has('\\Seen'),
        from: fmtAddr(m.envelope.from),
        subject: m.envelope.subject || '(không có tiêu đề)',
        date: m.envelope.date
      });
    }
    return { total, items: items.reverse() };
  } finally { lock.release(); }
})));

app.get('/api/message', wrap(req => withImap(async c => {
  let source;
  let uid;
  const lock = await c.getMailboxLock(req.query.folder);
  try {
    uid = Number(req.query.uid);
    const msg = await c.fetchOne(uid, { source: true }, { uid: true });
    if (!msg) throw new Error('Không tìm thấy thư');
    await c.messageFlagsAdd(uid, ['\\Seen'], { uid: true });
    source = msg.source;
  } finally { lock.release(); }
  const p = await simpleParser(source);
  const html = p.html ? sanitizeHtml(p.html, {
      allowedTags: sanitizeHtml.defaults.allowedTags.concat(['img', 'h1', 'h2', 'span', 'font']),
      allowedAttributes: { a: ['href', 'name'], img: ['src', 'alt', 'width', 'height'], '*': ['style'] },
      allowedSchemes: ['http', 'https', 'mailto']
    }) : null;
  return {
    from: p.from?.text || '', to: p.to?.text || '', subject: p.subject || '',
    date: p.date || null, html, text: p.text || '',
    attachments: (p.attachments || []).map(a => a.filename || 'tệp')
  };
})));

app.post('/api/delete', wrap(req => withImap(async c => {
  const lock = await c.getMailboxLock(req.body.folder);
  try { await c.messageDelete(Number(req.body.uid), { uid: true }); return { ok: true }; }
  finally { lock.release(); }
})));

app.post('/api/send', wrap(async req => {
  const c = need();
  const info = await nodemailer.createTransport({ streamTransport: true, buffer: true, newline: 'windows' })
    .sendMail({ from: c.user, to: req.body.to, subject: req.body.subject, text: req.body.body });
  const message = { raw: info.message, envelope: info.envelope };
  const t = nodemailer.createTransport({ host: HOST, port: 465, secure: true, auth: { user: c.user, pass: c.pass } });
  await t.sendMail({ raw: message.raw, envelope: message.envelope });
  try {
    const client = await connectForCurrentCredentials();
    const destination = sentFolderFromList(await client.list());
    if (!destination) return { ok: true, saved: false };
    const result = await client.append(destination, message.raw, ['\\Seen']);
    if (!result) return { ok: true, saved: false, sentFolder: destination };
    return { ok: true, saved: true, sentFolder: destination };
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
