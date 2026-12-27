const express = require('express'), http = require('http'), crypto = require('crypto'), path = require('path');
const { Server } = require('socket.io');
const { createClient } = require('@libsql/client');
const QRCode = require('qrcode');
const webpush = require('web-push');

const SECRET = process.env.SECRET || 'change-this-secret';
const ADMIN_ID = process.env.ADMIN_ID || '';
const db = createClient({
  url: process.env.TURSO_DATABASE_URL || 'file:local.db',
  authToken: process.env.TURSO_AUTH_TOKEN
});
const q = (sql, args = []) => db.execute({ sql, args });

const app = express();
app.set('trust proxy', 1); // Render-এর পেছনে আসল https ও IP পেতে
app.use(express.json());
// সাইটের ঠিকানার QR কোড (নিজস্ব ডোমেইন থাকলে APP_URL সেট করা যায়)
app.get('/qr.svg', async (req, res) => {
  try { res.type('svg').send(await QRCode.toString(process.env.APP_URL || req.protocol + '://' + req.get('host'), { type: 'svg', margin: 2 })); }
  catch (e) { console.error(e); res.sendStatus(500); }
});
app.use(express.static(path.join(__dirname, 'public')));
app.get('/health', (_, r) => r.send('ok'));
const server = http.createServer(app);
const io = new Server(server);

/* ---------- auth helpers ---------- */
// টোকেনে পাসওয়ার্ড হ্যাশ মেশানো আছে — পাসওয়ার্ড বদলালে পুরনো টোকেন আপনাআপনি বাতিল হয়
const sign = (id, pass) => id + '.' + crypto.createHmac('sha256', SECRET).update(id + ':' + pass).digest('hex');
const authToken = async t => {
  if (typeof t !== 'string') return null;
  const u = (await q('SELECT id,name,pass,banned FROM users WHERE id=?', [t.split('.')[0]])).rows[0];
  if (!u || u.banned) return null;
  const ok = sign(u.id, u.pass);
  return ok.length === t.length && crypto.timingSafeEqual(Buffer.from(ok), Buffer.from(t)) ? u : null;
};
const hash = (pw, salt = crypto.randomBytes(16).toString('hex')) =>
  salt + ':' + crypto.scryptSync(pw, salt, 32).toString('hex');
const check = (pw, st) => {
  const h = hash(pw, st.split(':')[0]);
  return h.length === st.length && crypto.timingSafeEqual(Buffer.from(h), Buffer.from(st));
};

app.post('/api/register', async (req, res) => {
  try {
    const { id, name, password } = req.body || {};
    if (!/^\d{11}$/.test(id || '')) return res.status(400).json({ error: 'নাম্বার অবশ্যই ১১ সংখ্যার হতে হবে' });
    if (!name || !name.trim() || name.length > 30) return res.status(400).json({ error: 'নাম দিন (সর্বোচ্চ ৩০ অক্ষর)' });
    if (!password || password.length < 4) return res.status(400).json({ error: 'পাসওয়ার্ড কমপক্ষে ৪ অক্ষর হতে হবে' });
    if ((await q('SELECT 1 FROM users WHERE id=?', [id])).rows.length)
      return res.status(400).json({ error: 'এই নাম্বার দিয়ে আগেই অ্যাকাউন্ট খোলা হয়েছে' });
    const ph = hash(password);
    await q('INSERT INTO users(id,name,pass,last_seen,banned) VALUES(?,?,?,?,0)', [id, name.trim(), ph, Date.now()]);
    res.json({ token: sign(id, ph) });
  } catch (e) { console.error(e); res.status(500).json({ error: 'সার্ভারে সমস্যা হয়েছে' }); }
});

app.post('/api/login', async (req, res) => {
  try {
    const { id, password } = req.body || {};
    const u = (await q('SELECT pass,banned FROM users WHERE id=?', [String(id || '')])).rows[0];
    if (!u || !check(String(password || ''), u.pass)) return res.status(401).json({ error: 'নাম্বার বা পাসওয়ার্ড ভুল' });
    if (u.banned) return res.status(403).json({ error: 'এই অ্যাকাউন্টটি অ্যাডমিন বন্ধ করে রেখেছেন' });
    res.json({ token: sign(String(id), u.pass) });
  } catch (e) { console.error(e); res.status(500).json({ error: 'সার্ভারে সমস্যা হয়েছে' }); }
});

/* ---------- সাহায্যের আবেদন (লগইন ছাড়াও পাঠানো যায়) ---------- */
const reqHits = new Map(); // IP -> গত ১ ঘণ্টার আবেদনের সময়
const TRANSIT_ORIGIN = process.env.TRANSIT_ORIGIN || 'https://joynalabydin.github.io';
const SOURCES = { 'transit-login': 'ট্রানজিট (লগইন পেজ)', 'transit-contact': 'ট্রানজিট (কন্টাক্ট পেজ)' };
app.use('/api/requests', (req, res, next) => { // ট্রানজিট সাইট থেকে আবেদন পাঠানোর অনুমতি
  if (req.headers.origin === TRANSIT_ORIGIN)
    res.set({ 'Access-Control-Allow-Origin': TRANSIT_ORIGIN, 'Access-Control-Allow-Headers': 'Content-Type', 'Access-Control-Allow-Methods': 'POST', Vary: 'Origin' });
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});
app.post('/api/requests', async (req, res) => {
  try {
    const b = req.body || {}, t = x => String(x || '').trim();
    const name = t(b.name).slice(0, 30), mobile = t(b.mobile), email = t(b.email).slice(0, 100), details = t(b.details).slice(0, 2000);
    const transit = req.headers.origin === TRANSIT_ORIGIN && Object.hasOwn(SOURCES, b.source);
    const source = transit ? SOURCES[b.source] : 'bd Chat';
    const type = transit ? t(b.type).slice(0, 60) || 'অন্যান্য'
      : ['পাসওয়ার্ড রিসেট', 'অ্যাকাউন্ট সমস্যা', 'অন্যান্য'].includes(b.type) ? b.type : 'অন্যান্য';
    const bad = m => res.status(400).json({ error: m });
    if (!name) return bad('নাম দিন');
    if (!(transit && !mobile) && !/^\d{11}$/.test(mobile)) return bad('মোবাইল নাম্বার ১১ সংখ্যার হতে হবে');
    if (!/^[^\s@<>"?&#]+@[^\s@<>"?&#]+\.[^\s@<>"?&#]+$/.test(email)) return bad('সঠিক ইমেইল দিন');
    const hits = (reqHits.get(req.ip) || []).filter(x => x > Date.now() - 36e5);
    const pending = Number((await q("SELECT COUNT(*) c FROM requests WHERE done=0 AND (email=? OR (mobile!='' AND mobile=?))", [email, mobile])).rows[0].c);
    if (hits.length >= 5 || pending >= 3) return res.status(429).json({ error: 'আপনার আবেদন আগেই জমা আছে, অনুগ্রহ করে অপেক্ষা করুন' });
    reqHits.set(req.ip, [...hits, Date.now()]);
    await q('INSERT INTO requests(name,mobile,email,type,details,ts,done,source) VALUES(?,?,?,?,?,?,0,?)', [name, mobile, email, type, details, Date.now(), source]);
    res.json({ ok: 1 });
  } catch (e) { console.error(e); res.status(500).json({ error: 'সার্ভারে সমস্যা হয়েছে' }); }
});

/* ---------- chat helpers ---------- */
// DM chat id: "dm:<smallerNumber>:<largerNumber>"   Group chat id: "g:<id>"
async function can(chatId, uid) {
  if (typeof chatId !== 'string') return false;
  if (chatId === 'notes:' + uid) return true;
  if (chatId.startsWith('dm:')) {
    const ids = chatId.split(':').slice(1);
    if (ids.length !== 2 || !ids.includes(uid) || !(ids[0] < ids[1])) return false;
    return (await q('SELECT COUNT(*) c FROM users WHERE id IN (?,?)', ids)).rows[0].c == 2;
  }
  if (/^g:\d+$/.test(chatId))
    return (await q('SELECT 1 FROM group_members WHERE group_id=? AND user_id=?', [chatId.slice(2), uid])).rows.length > 0;
  return false;
}
async function members(chatId) {
  if (chatId.startsWith('notes:')) return [chatId.slice(6)];
  if (chatId.startsWith('dm:')) return chatId.split(':').slice(1);
  return (await q('SELECT user_id FROM group_members WHERE group_id=?', [chatId.slice(2)])).rows.map(r => r.user_id);
}
async function meta(chatId, uid) {
  if (chatId.startsWith('notes:')) return { id: chatId, type: 'notes', title: 'Notes' };
  if (chatId.startsWith('dm:')) {
    const peer = chatId.split(':').slice(1).find(x => x !== uid);
    const p = (await q('SELECT name FROM users WHERE id=?', [peer])).rows[0];
    return { id: chatId, type: 'dm', peer, title: p ? p.name : peer };
  }
  const g = (await q('SELECT name FROM chat_groups WHERE id=?', [chatId.slice(2)])).rows[0];
  return { id: chatId, type: 'group', title: g ? g.name : '?' };
}
async function chatList(uid) {
  const ids = new Set(['notes:' + uid]);
  (await q(`SELECT DISTINCT chat_id FROM messages WHERE chat_id LIKE 'dm:%' AND chat_id LIKE ?`, ['%' + uid + '%']))
    .rows.forEach(r => ids.add(r.chat_id));
  (await q('SELECT group_id FROM group_members WHERE user_id=?', [uid])).rows.forEach(r => ids.add('g:' + r.group_id));
  const out = [];
  for (const id of ids) {
    const m = await meta(id, uid);
    const l = (await q('SELECT body,ts,sender FROM messages WHERE chat_id=? ORDER BY id DESC LIMIT 1', [id])).rows[0];
    const un = (await q(
      `SELECT COUNT(*) c FROM messages WHERE chat_id=? AND sender!=? AND id>COALESCE((SELECT last_id FROM reads WHERE chat_id=? AND user_id=?),0)`,
      [id, uid, id, uid])).rows[0].c;
    out.push({ ...m, last: l ? { body: l.body, ts: Number(l.ts), sender: l.sender } : null, unread: Number(un) });
  }
  return out.sort((a, b) => ((b.last && b.last.ts) || 0) - ((a.last && a.last.ts) || 0));
}

/* ---------- realtime ---------- */
const online = new Map(); // userId -> number of open sockets

io.use(async (s, next) => {
  try {
    const u = await authToken(s.handshake.auth && s.handshake.auth.token);
    if (!u) return next(new Error('auth'));
    s.uid = u.id; s.data.name = u.name; next();
  } catch (e) { next(new Error('auth')); }
});

io.on('connection', s => {
  const uid = s.uid;
  // অ্যাডমিন প্যানেলের লাইভ মনিটর: অনলাইন/চ্যাট হিসেবে গণ্য হবে না
  if (s.handshake.auth.admin && ADMIN_ID && uid === ADMIN_ID) { s.join('admin'); return; }
  const on = (ev, fn) => s.on(ev, async (d, cb) => {
    cb = typeof cb === 'function' ? cb : () => {};
    try { await fn(d || {}, cb); } catch (e) { console.error(ev, e); cb({ error: 'সমস্যা হয়েছে, আবার চেষ্টা করুন' }); }
  });

  on('find_user', async ({ id }, cb) => {
    if (!/^\d{11}$/.test(id || '')) return cb({ error: 'নাম্বার ১১ সংখ্যার হতে হবে' });
    if (id === uid) return cb({ error: 'নিজের সাথে চ্যাট করা যাবে না' });
    const u = (await q('SELECT id,name FROM users WHERE id=?', [id])).rows[0];
    cb(u ? { user: { id: u.id, name: u.name } } : { error: 'এই নাম্বারে কোনো অ্যাকাউন্ট নেই' });
  });

  on('history', async ({ chatId }, cb) => {
    if (!(await can(chatId, uid))) return cb({ error: 1 });
    const messages = (await q(
      `SELECT m.id,m.sender,u.name senderName,m.body,m.ts,m.status,m.file_id,m.file_name,m.file_mime,m.file_size,m.fwd,f.expires fexp
       FROM messages m JOIN users u ON u.id=m.sender LEFT JOIN files f ON f.id=m.file_id
       WHERE m.chat_id=? ORDER BY m.id DESC LIMIT 100`, [chatId])).rows
      .reverse().map(r => ({ id: Number(r.id), chatId, sender: r.sender, senderName: r.senderName, body: r.body, ts: Number(r.ts), status: Number(r.status),
        fwd: Number(r.fwd || 0),
        file: r.file_id ? { id: r.file_id, name: r.file_name, mime: r.file_mime, size: Number(r.file_size), gone: !r.fexp || Number(r.fexp) < Date.now() } : null }));
    let peerRead = 0;
    if (chatId.startsWith('dm:')) {
      const peer = chatId.split(':').slice(1).find(x => x !== uid);
      const r = (await q('SELECT last_id FROM reads WHERE chat_id=? AND user_id=?', [chatId, peer])).rows[0];
      peerRead = r ? Number(r.last_id) : 0;
    }
    cb({ messages, peerRead });
  });

  on('send', async ({ chatId, body }, cb) => {
    body = String(body || '').trim().slice(0, 2000);
    if (!body || !(await can(chatId, uid))) return cb({ error: 1 });
    await postMessage(uid, s.data.name, chatId, body, null);
    cb({ ok: 1 });
  });

  // নিজের পাঠানো মেসেজ সবার কাছ থেকে ডিলিট
  on('delete_message', async ({ id }, cb) => {
    const m = (await q('SELECT chat_id,sender,file_id FROM messages WHERE id=?', [Number(id) || 0])).rows[0];
    if (!m || m.sender !== uid || !(await can(m.chat_id, uid))) return cb({ error: 'এই মেসেজ ডিলিট করা যাবে না' });
    const chatId = m.chat_id;
    if (m.file_id) await q('DELETE FROM files WHERE id=?', [m.file_id]);
    await q('DELETE FROM messages WHERE id=?', [Number(id)]);
    const l = (await q('SELECT body,ts,sender FROM messages WHERE chat_id=? ORDER BY id DESC LIMIT 1', [chatId])).rows[0];
    const last = l ? { body: l.body, ts: Number(l.ts), sender: l.sender } : null;
    for (const r of await members(chatId)) {
      const unread = Number((await q(
        `SELECT COUNT(*) c FROM messages WHERE chat_id=? AND sender!=? AND id>COALESCE((SELECT last_id FROM reads WHERE chat_id=? AND user_id=?),0)`,
        [chatId, r, chatId, r])).rows[0].c);
      io.to('u:' + r).emit('message_deleted', { chatId, id: Number(id), last, unread });
    }
    cb({ ok: 1 });
  });

  on('change_password', async ({ old, password }, cb) => {
    if (uid === ADMIN_ID) return cb({ error: 'অ্যাডমিনের পাসওয়ার্ড Render-এর ADMIN_PASSWORD থেকে বদলান' });
    password = String(password || '');
    if (password.length < 4) return cb({ error: 'নতুন পাসওয়ার্ড কমপক্ষে ৪ অক্ষর হতে হবে' });
    const u = (await q('SELECT pass FROM users WHERE id=?', [uid])).rows[0];
    if (!u || !check(String(old || ''), u.pass)) return cb({ error: 'বর্তমান পাসওয়ার্ড ভুল' });
    const ph = hash(password);
    await q('UPDATE users SET pass=? WHERE id=?', [ph, uid]);
    await q('DELETE FROM push_subs WHERE user_id=?', [uid]); // পুরনো ডিভাইসে আর নোটিফিকেশন যাবে না
    s.to('u:' + uid).disconnectSockets(true); // অন্য ডিভাইস থেকে লগআউট
    cb({ token: sign(uid, ph) });
  });

  on('forward', async ({ id, to }, cb) => {
    to = [...new Set(Array.isArray(to) ? to.map(String) : [])].slice(0, 10);
    if (!to.length) return cb({ error: 'কমপক্ষে একটি চ্যাট বাছুন' });
    const m = (await q('SELECT chat_id,body,file_id,file_name,file_mime,file_size FROM messages WHERE id=?', [Number(id)])).rows[0];
    if (!m || !(await can(m.chat_id, uid))) return cb({ error: 'মেসেজটি পাওয়া যায়নি' });
    if (m.file_id) {
      if (!(await q('SELECT 1 FROM files WHERE id=? AND expires>?', [m.file_id, Date.now()])).rows.length)
        return cb({ error: 'ফাইলের মেয়াদ শেষ, ফরওয়ার্ড করা যাবে না' });
      const cnt = Number((await q('SELECT COUNT(*) c FROM files WHERE uploader=? AND ts>?', [uid, Date.now() - FILE_TTL])).rows[0].c);
      if (uid !== ADMIN_ID && cnt + to.length > DAILY_FILES) return cb({ error: 'ফাইল পাঠানোর দৈনিক সীমা শেষ' });
    }
    let sent = 0;
    for (const t of to) {
      if (!(await can(t, uid))) continue;
      if (m.file_id) {
        const nid = crypto.randomBytes(12).toString('hex'), ts = Date.now();
        // ফাইলের কপি নতুন চ্যাটের নামে — নতুন করে ২৪ ঘণ্টা মেয়াদ
        await q('INSERT INTO files(id,chat_id,uploader,mime,data,ts,expires) SELECT ?,?,?,mime,data,?,? FROM files WHERE id=?',
          [nid, t, uid, ts, ts + FILE_TTL, m.file_id]);
        await postMessage(uid, s.data.name, t, m.body, { id: nid, name: m.file_name, mime: m.file_mime, size: Number(m.file_size) }, 1);
      } else await postMessage(uid, s.data.name, t, m.body, null, 1);
      sent++;
    }
    cb({ ok: 1, sent });
  });

  on('read', async ({ chatId }) => {
    if (!(await can(chatId, uid))) return;
    const mx = (await q('SELECT MAX(id) m FROM messages WHERE chat_id=?', [chatId])).rows[0].m || 0;
    await q(`INSERT INTO reads(chat_id,user_id,last_id) VALUES(?,?,?)
             ON CONFLICT(chat_id,user_id) DO UPDATE SET last_id=excluded.last_id`, [chatId, uid, mx]);
    if (chatId.startsWith('dm:'))
      for (const r of await members(chatId)) if (r !== uid) io.to('u:' + r).emit('read_receipt', { chatId, upTo: Number(mx) });
  });

  on('typing', async ({ chatId, on: isOn }) => {
    if (!(await can(chatId, uid))) return;
    for (const r of await members(chatId))
      if (r !== uid) io.to('u:' + r).emit('typing', { chatId, userId: uid, name: s.data.name, on: !!isOn });
  });

  on('create_group', async ({ name, members: list }, cb) => {
    name = String(name || '').trim().slice(0, 40);
    if (!name) return cb({ error: 'গ্রুপের নাম দিন' });
    list = [...new Set((Array.isArray(list) ? list : []).map(String))].filter(x => x !== uid);
    if (!list.length || list.length > 100 || !list.every(x => /^\d{11}$/.test(x)))
      return cb({ error: 'কমপক্ষে ১টি সঠিক ১১ সংখ্যার সদস্য নাম্বার দিন' });
    const found = (await q(`SELECT id FROM users WHERE id IN (${list.map(() => '?').join(',')})`, list)).rows.map(r => r.id);
    const missing = list.filter(x => !found.includes(x));
    if (missing.length) return cb({ error: 'এই নাম্বারে অ্যাকাউন্ট নেই: ' + missing.join(', ') });
    const g = await q('INSERT INTO chat_groups(name,created_by) VALUES(?,?)', [name, uid]);
    const gid = Number(g.lastInsertRowid);
    await db.batch([uid, ...list].map(u => ({ sql: 'INSERT INTO group_members(group_id,user_id) VALUES(?,?)', args: [gid, u] })), 'write');
    const chatId = 'g:' + gid;
    for (const u of list) io.to('u:' + u).emit('chat_added', { ...(await meta(chatId, u)), last: null, unread: 0 });
    cb({ chat: { ...(await meta(chatId, uid)), last: null, unread: 0 } });
  });

  on('get_presence', async ({ ids }, cb) => {
    ids = (Array.isArray(ids) ? ids : []).slice(0, 200).map(String);
    if (!ids.length) return cb({});
    const rows = (await q(`SELECT id,last_seen FROM users WHERE id IN (${ids.map(() => '?').join(',')})`, ids)).rows;
    const out = {};
    rows.forEach(r => out[r.id] = { online: online.has(r.id), lastSeen: Number(r.last_seen) });
    cb(out);
  });

  s.on('disconnect', async () => {
    const n = (online.get(uid) || 1) - 1;
    if (n > 0) return online.set(uid, n);
    online.delete(uid);
    const t = Date.now();
    try { await q('UPDATE users SET last_seen=? WHERE id=?', [t, uid]); } catch (e) { console.error(e); }
    io.emit('presence', { id: uid, online: false, lastSeen: t });
  });

  // connection setup
  (async () => {
    try {
      const u = (await q('SELECT id,name FROM users WHERE id=?', [uid])).rows[0];
      if (!u) return s.disconnect();
      s.data.name = u.name;
      s.join('u:' + uid);
      const first = !online.has(uid);
      online.set(uid, (online.get(uid) || 0) + 1);
      if (first) io.emit('presence', { id: uid, online: true });
      // messages that arrived while offline are now "delivered"
      const p = (await q(
        `SELECT id,chat_id,sender FROM messages WHERE status=0 AND sender!=? AND chat_id LIKE 'dm:%' AND chat_id LIKE ?`,
        [uid, '%' + uid + '%'])).rows;
      if (p.length) {
        await q(`UPDATE messages SET status=1 WHERE id IN (${p.map(() => '?').join(',')})`, p.map(r => r.id));
        const by = {};
        p.forEach(r => { const k = r.sender + '|' + r.chat_id; (by[k] = by[k] || []).push(Number(r.id)); });
        for (const k in by) { const [snd, cid] = k.split('|'); io.to('u:' + snd).emit('delivered', { chatId: cid, ids: by[k] }); }
      }
      s.emit('init', { me: { id: u.id, name: u.name }, chats: await chatList(uid) });
    } catch (e) { console.error(e); }
  })();
});

/* ---------- মেসেজ পাঠানো (টেক্সট ও ফাইল দুটোর জন্য) ---------- */
async function postMessage(uid, name, chatId, body, file, fwd) {
  const rec = await members(chatId), ts = Date.now();
  const status = chatId.startsWith('dm:') && rec.some(r => r !== uid && online.has(r)) ? 1 : 0;
  const res = await q('INSERT INTO messages(chat_id,sender,body,ts,status,file_id,file_name,file_mime,file_size,fwd) VALUES(?,?,?,?,?,?,?,?,?,?)',
    [chatId, uid, body, ts, status, file ? file.id : null, file ? file.name : null, file ? file.mime : null, file ? file.size : null, fwd ? 1 : 0]);
  const msg = { id: Number(res.lastInsertRowid), chatId, sender: uid, senderName: name, body, ts, status, fwd: fwd ? 1 : 0,
    file: file ? { id: file.id, name: file.name, mime: file.mime, size: file.size } : null };
  let sm;
  for (const r of rec) { const m = await meta(chatId, r); if (r === uid) sm = m; io.to('u:' + r).emit('message', { ...msg, chat: m }); }
  if (!chatId.startsWith('notes:')) io.to('admin').emit('admin_message', { ...msg, label: chatId.startsWith('dm:') ? name + ' → ' + sm.title : sm.title + ' (গ্রুপ)' });
  const others = rec.filter(r => r !== uid);
  if (others.length) pushTo(others, { title: chatId.startsWith('dm:') ? name : sm.title + ' • ' + name, body: body.slice(0, 120), chatId }).catch(() => {});
  return msg;
}

/* ---------- ফাইল শেয়ার (ছবি ও PDF, ২৪ ঘণ্টা পর অটো-ডিলিট) ---------- */
const FILE_TTL = 24 * 60 * 60 * 1000, MAX_FILE = 10 * 1024 * 1024, DAILY_FILES = 30;
const sniff = (b, mime) => {
  if (mime === 'application/pdf') return b.slice(0, 5).toString() === '%PDF-';
  if (mime === 'image/jpeg') return b[0] === 0xff && b[1] === 0xd8;
  if (mime === 'image/png') return b.slice(1, 4).toString() === 'PNG';
  if (mime === 'image/gif') return b.slice(0, 3).toString() === 'GIF';
  if (mime === 'image/webp') return b.slice(0, 4).toString() === 'RIFF' && b.slice(8, 12).toString() === 'WEBP';
  return false;
};
const bearer = req => (req.headers.authorization || '').replace('Bearer ', '');

app.post('/api/upload', express.raw({ type: () => true, limit: '11mb' }), async (req, res) => {
  try {
    const u = await authToken(bearer(req));
    if (!u) return res.status(401).json({ error: 'আবার লগইন করুন' });
    const chatId = String(req.query.chatId || ''), mime = String(req.query.type || '').toLowerCase();
    if (!(await can(chatId, u.id))) return res.status(403).json({ error: 'অনুমতি নেই' });
    if (!/^(image\/(jpeg|png|webp|gif)|application\/pdf)$/.test(mime)) return res.status(400).json({ error: 'শুধু ছবি ও PDF পাঠানো যাবে' });
    const buf = req.body;
    if (!Buffer.isBuffer(buf) || !buf.length) return res.status(400).json({ error: 'ফাইল খালি' });
    if (buf.length > MAX_FILE) return res.status(400).json({ error: 'ফাইল সর্বোচ্চ ১০ MB হতে পারবে' });
    if (!sniff(buf, mime)) return res.status(400).json({ error: 'ফাইলটি সঠিক ছবি/PDF নয়' });
    const cnt = Number((await q('SELECT COUNT(*) c FROM files WHERE uploader=? AND ts>?', [u.id, Date.now() - FILE_TTL])).rows[0].c);
    if (cnt >= DAILY_FILES && u.id !== ADMIN_ID) return res.status(429).json({ error: 'আজকের ফাইল পাঠানোর সীমা (২৪ ঘণ্টায় ৩০টি) শেষ' });
    const name = String(req.query.name || 'file').replace(/[\\/\r\n"<>]/g, '_').slice(0, 80);
    const id = crypto.randomBytes(12).toString('hex'), ts = Date.now();
    await q('INSERT INTO files(id,chat_id,uploader,mime,data,ts,expires) VALUES(?,?,?,?,?,?,?)', [id, chatId, u.id, mime, new Uint8Array(buf), ts, ts + FILE_TTL]);
    const body = mime.startsWith('image/') ? '📷 ছবি' : '📄 ' + name;
    await postMessage(u.id, u.name, chatId, body, { id, name, mime, size: buf.length });
    res.json({ ok: 1 });
  } catch (e) { console.error(e); res.status(500).json({ error: 'ফাইল পাঠানো যায়নি' }); }
});

app.get('/api/file/:id', async (req, res) => {
  try {
    const u = await authToken(bearer(req));
    if (!u) return res.status(401).json({ error: 'আবার লগইন করুন' });
    const f = (await q('SELECT chat_id,mime,data FROM files WHERE id=? AND expires>?', [req.params.id, Date.now()])).rows[0];
    if (!f) return res.status(404).json({ error: 'ফাইলের মেয়াদ শেষ' });
    if (u.id !== ADMIN_ID && !(await can(f.chat_id, u.id))) return res.status(403).json({ error: 'অনুমতি নেই' });
    res.set({ 'Content-Type': f.mime, 'Cache-Control': 'private, max-age=3600', 'X-Content-Type-Options': 'nosniff' });
    res.send(Buffer.from(f.data));
  } catch (e) { console.error(e); res.status(500).json({ error: 'সমস্যা হয়েছে' }); }
});

/* ---------- পুশ নোটিফিকেশন (ব্রাউজার বন্ধ থাকলেও আসে) ---------- */
let vapidPub = '';
async function initPush() {
  let pub = process.env.VAPID_PUBLIC_KEY, priv = process.env.VAPID_PRIVATE_KEY;
  if (!pub || !priv) { // কী না দিলে নিজে বানিয়ে ডাটাবেসে রেখে দেয়
    (await q("SELECT k,v FROM settings WHERE k IN ('vapid_pub','vapid_priv')")).rows.forEach(r => { if (r.k === 'vapid_pub') pub = r.v; else priv = r.v; });
    if (!pub || !priv) {
      const k = webpush.generateVAPIDKeys(); pub = k.publicKey; priv = k.privateKey;
      await q('INSERT OR REPLACE INTO settings(k,v) VALUES(?,?)', ['vapid_pub', pub]);
      await q('INSERT OR REPLACE INTO settings(k,v) VALUES(?,?)', ['vapid_priv', priv]);
    }
  }
  webpush.setVapidDetails(process.env.VAPID_SUBJECT || 'mailto:admin@bd-chat.app', pub, priv);
  vapidPub = pub;
}
async function pushTo(users, payload) {
  if (!vapidPub || !users.length) return;
  const rows = (await q(`SELECT endpoint,p256dh,auth FROM push_subs WHERE user_id IN (${users.map(() => '?').join(',')})`, users)).rows;
  const data = JSON.stringify(payload);
  await Promise.all(rows.map(r => webpush.sendNotification({ endpoint: r.endpoint, keys: { p256dh: r.p256dh, auth: r.auth } }, data, { TTL: 3600 })
    .catch(async e => {
      if (e.statusCode === 404 || e.statusCode === 410) await q('DELETE FROM push_subs WHERE endpoint=?', [r.endpoint]);
      else console.error('push', e.statusCode || e.message);
    })));
}
app.get('/api/push/key', (_, res) => res.json({ key: vapidPub }));
app.post('/api/push/subscribe', async (req, res) => {
  try {
    const u = await authToken(bearer(req));
    if (!u) return res.status(401).json({ error: 'আবার লগইন করুন' });
    const b = req.body || {};
    if (!b.endpoint || !b.keys || !b.keys.p256dh || !b.keys.auth) return res.status(400).json({ error: 'ভুল সাবস্ক্রিপশন' });
    await q(`INSERT INTO push_subs(endpoint,user_id,p256dh,auth,ts) VALUES(?,?,?,?,?)
             ON CONFLICT(endpoint) DO UPDATE SET user_id=excluded.user_id,p256dh=excluded.p256dh,auth=excluded.auth`,
      [String(b.endpoint), u.id, String(b.keys.p256dh), String(b.keys.auth), Date.now()]);
    res.json({ ok: 1 });
  } catch (e) { console.error(e); res.status(500).json({ error: 'সমস্যা হয়েছে' }); }
});
app.post('/api/push/unsubscribe', async (req, res) => {
  try {
    const u = await authToken(bearer(req));
    if (u) await q('DELETE FROM push_subs WHERE endpoint=? AND user_id=?', [String((req.body || {}).endpoint || ''), u.id]);
    res.json({ ok: 1 });
  } catch (e) { res.json({ ok: 1 }); }
});

async function cleanup() {
  try {
    const r = await q('DELETE FROM files WHERE expires<?', [Date.now()]);
    if (r.rowsAffected) console.log('মেয়াদোত্তীর্ণ ফাইল মোছা হয়েছে: ' + r.rowsAffected);
  } catch (e) { console.error('cleanup', e); }
}

/* ---------- admin ---------- */
const admin = require('./admin')({ app, io, q, db, online, meta, members, hash, check, authToken, ADMIN_ID });

/* ---------- start ---------- */
(async () => {
  await db.batch([
    `CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, name TEXT NOT NULL, pass TEXT NOT NULL, last_seen INTEGER, banned INTEGER DEFAULT 0)`,
    `CREATE TABLE IF NOT EXISTS chat_groups(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, created_by TEXT)`,
    `CREATE TABLE IF NOT EXISTS group_members(group_id INTEGER, user_id TEXT, PRIMARY KEY(group_id,user_id))`,
    `CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY AUTOINCREMENT, chat_id TEXT NOT NULL, sender TEXT NOT NULL, body TEXT NOT NULL, ts INTEGER NOT NULL, status INTEGER DEFAULT 0)`,
    `CREATE INDEX IF NOT EXISTS idx_msg_chat ON messages(chat_id,id)`,
    `CREATE TABLE IF NOT EXISTS files(id TEXT PRIMARY KEY, chat_id TEXT, uploader TEXT, mime TEXT, data BLOB, ts INTEGER, expires INTEGER)`,
    `CREATE INDEX IF NOT EXISTS idx_files_exp ON files(expires)`,
    `CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT)`,
    `CREATE TABLE IF NOT EXISTS push_subs(endpoint TEXT PRIMARY KEY, user_id TEXT, p256dh TEXT, auth TEXT, ts INTEGER)`,
    `CREATE INDEX IF NOT EXISTS idx_push_user ON push_subs(user_id)`,
    `CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, mobile TEXT, email TEXT, type TEXT, details TEXT, ts INTEGER, done INTEGER DEFAULT 0)`,
    `CREATE TABLE IF NOT EXISTS reads(chat_id TEXT, user_id TEXT, last_id INTEGER, PRIMARY KEY(chat_id,user_id))`
  ], 'write');
  try { await q('ALTER TABLE users ADD COLUMN banned INTEGER DEFAULT 0'); } catch (e) { /* কলাম আগে থেকেই আছে */ }
  for (const c of ['file_id TEXT', 'file_name TEXT', 'file_mime TEXT', 'file_size INTEGER', 'fwd INTEGER DEFAULT 0'])
    try { await q('ALTER TABLE messages ADD COLUMN ' + c); } catch (e) { /* কলাম আগে থেকেই আছে */ }
  try { await q('ALTER TABLE requests ADD COLUMN source TEXT'); } catch (e) { /* কলাম আগে থেকেই আছে */ }
  await admin.ensureAdmin();
  await initPush();
  const port = process.env.PORT || 3000;
  server.listen(port, () => console.log('Chat running on port ' + port));
  cleanup();
  setInterval(cleanup, 10 * 60 * 1000); // প্রতি ১০ মিনিটে মেয়াদোত্তীর্ণ ফাইল মোছা
})();
