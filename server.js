const express = require('express');
const path = require('path');
const { ImapFlow } = require('imapflow');
const { simpleParser } = require('mailparser');
const nodemailer = require('nodemailer');
const sanitizeHtml = require('sanitize-html');

const HOST = process.env.MAIL_HOST || 'mail.gaiacosmetics.vn';
const PORT = 3000;
let creds = null; // chỉ giữ trong bộ nhớ khi chương trình đang chạy
let imap = null;
let imapConnect = null;
let authGeneration = 0;
let loginAttempt = 0;

const app = express();
app.use(express.json({ limit: '2mb' }));
const fs = require('fs');
const INDEX = [path.join(__dirname, 'static', 'index.html'), path.join(__dirname, 'index.html')].find(p => fs.existsSync(p));
app.get('/', (req, res) => INDEX
  ? res.sendFile(INDEX)
  : res.status(404).send('Không tìm thấy index.html. Hãy đặt file index.html vào thư mục static, cạnh server.js.'));

const wrap = fn => async (req, res) => {
  try { res.json(await fn(req)); }
  catch (e) { res.status(400).send(e.responseText || e.message || String(e)); }
};
const need = () => { if (!creds) throw new Error('Chưa đăng nhập'); return creds; };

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
  const generation = authGeneration;
  if (imap && imap.usable) return Promise.resolve(imap);
  if (imapConnect?.generation === generation) {
    return imapConnect.promise;
  }
  const promise = connectImap(current).then(client => {
    if (generation !== authGeneration || creds !== current) {
      closeImap(client);
      throw new Error('Phiên đăng nhập đã thay đổi');
    }
    const previous = imap;
    imap = client;
    if (previous && previous !== client) closeImap(previous);
    return client;
  });
  imapConnect = { generation, promise };
  promise.then(() => {
    if (imapConnect?.promise === promise) imapConnect = null;
  }, () => {
    if (imapConnect?.promise === promise) imapConnect = null;
  });
  return promise;
}
async function withImap(fn) {
  return fn(await connectForCurrentCredentials());
}
const fmtAddr = a => (a || []).map(x => `${x.name || ''} <${x.address || ''}>`).join(', ');

app.post('/api/login', wrap(async req => {
  const { email, password } = req.body;
  const nextCreds = { user: email, pass: password };
  const generation = ++loginAttempt;
  const client = await connectImap(nextCreds);
  if (generation < authGeneration) {
    closeImap(client);
    throw new Error('Phiên đăng nhập đã thay đổi');
  }
  const previous = imap;
  authGeneration = generation;
  creds = nextCreds;
  imap = client;
  if (previous && previous !== client) closeImap(previous);
  return { ok: true };
}));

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
  const t = nodemailer.createTransport({ host: HOST, port: 465, secure: true, auth: { user: c.user, pass: c.pass } });
  await t.sendMail({ from: c.user, to: req.body.to, subject: req.body.subject, text: req.body.body });
  return { ok: true };
}));

app.listen(PORT, '127.0.0.1', () => console.log(`Mở http://localhost:${PORT}`));
