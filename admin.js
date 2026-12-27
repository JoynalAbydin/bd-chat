// অ্যাডমিন API — শুধু ADMIN_ID নাম্বারের অ্যাকাউন্ট ব্যবহার করতে পারবে
module.exports = ({ app, io, q, db, online, meta, members, hash, check, authToken, ADMIN_ID }) => {
  const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';

  async function ensureAdmin() {
    if (!ADMIN_ID || !ADMIN_PASSWORD) return console.log('ADMIN_ID / ADMIN_PASSWORD সেট করা নেই — অ্যাডমিন প্যানেল বন্ধ');
    if (!/^\d{11}$/.test(ADMIN_ID)) return console.log('ADMIN_ID অবশ্যই ১১ সংখ্যার হতে হবে');
    const u = (await q('SELECT pass FROM users WHERE id=?', [ADMIN_ID])).rows[0];
    if (!u) await q('INSERT INTO users(id,name,pass,last_seen,banned) VALUES(?,?,?,?,0)', [ADMIN_ID, 'অ্যাডমিন', hash(ADMIN_PASSWORD), Date.now()]);
    else if (!check(ADMIN_PASSWORD, u.pass)) await q('UPDATE users SET pass=?,banned=0 WHERE id=?', [hash(ADMIN_PASSWORD), ADMIN_ID]);
    console.log('অ্যাডমিন প্রস্তুত: ' + ADMIN_ID);
  }

  const guard = async (req, res, next) => {
    try {
      const u = await authToken((req.headers.authorization || '').replace('Bearer ', ''));
      if (!u || !ADMIN_ID || u.id !== ADMIN_ID) return res.status(401).json({ error: 'অনুমতি নেই' });
      next();
    } catch (e) { res.status(401).json({ error: 'অনুমতি নেই' }); }
  };
  const A = '/api/admin';
  const wrap = fn => async (req, res) => {
    try { await fn(req, res); } catch (e) { console.error(e); res.status(500).json({ error: 'সার্ভারে সমস্যা হয়েছে' }); }
  };
  const bad = (res, m) => res.status(400).json({ error: m });
  const num = x => Number(x || 0);

  /* ড্যাশবোর্ড */
  app.get(A + '/stats', guard, wrap(async (req, res) => {
    const one = async (sql, a = []) => num((await q(sql, a)).rows[0].c);
    res.json({
      users: await one('SELECT COUNT(*) c FROM users'),
      online: online.size,
      messages: await one('SELECT COUNT(*) c FROM messages'),
      day: await one('SELECT COUNT(*) c FROM messages WHERE ts>=?', [Date.now() - 864e5]),
      groups: await one('SELECT COUNT(*) c FROM chat_groups'),
      requests: await one('SELECT COUNT(*) c FROM requests WHERE done=0')
    });
  }));

  /* ইউজারদের আবেদন */
  app.get(A + '/requests', guard, wrap(async (req, res) => {
    const rows = (await q('SELECT * FROM requests ORDER BY done, id DESC LIMIT 300')).rows;
    res.json(rows.map(r => ({ id: num(r.id), name: r.name, mobile: r.mobile, email: r.email, source: r.source || 'bd Chat', type: r.type, details: r.details, ts: num(r.ts), done: !!r.done })));
  }));
  app.post(A + '/requests/:id/done', guard, wrap(async (req, res) => {
    await q('UPDATE requests SET done=1 WHERE id=?', [req.params.id]);
    res.json({ ok: 1 });
  }));
  app.delete(A + '/requests/:id', guard, wrap(async (req, res) => {
    await q('DELETE FROM requests WHERE id=?', [req.params.id]);
    res.json({ ok: 1 });
  }));

  /* ইউজার কন্ট্রোল */
  app.get(A + '/users', guard, wrap(async (req, res) => {
    const s = '%' + String(req.query.search || '') + '%';
    const rows = (await q(
      `SELECT u.id,u.name,u.last_seen,u.banned,(SELECT COUNT(*) FROM messages m WHERE m.sender=u.id) msgs
       FROM users u WHERE u.id LIKE ? OR u.name LIKE ? ORDER BY u.last_seen DESC LIMIT 300`, [s, s])).rows;
    res.json(rows.map(r => ({ id: r.id, name: r.name, lastSeen: num(r.last_seen), banned: !!r.banned,
      msgs: num(r.msgs), online: online.has(r.id), admin: r.id === ADMIN_ID })));
  }));

  app.post(A + '/users/:id/password', guard, wrap(async (req, res) => {
    const pw = String((req.body || {}).password || '');
    if (pw.length < 4) return bad(res, 'পাসওয়ার্ড কমপক্ষে ৪ অক্ষর হতে হবে');
    if (req.params.id === ADMIN_ID) return bad(res, 'অ্যাডমিনের পাসওয়ার্ড Render-এর ADMIN_PASSWORD থেকে বদলান');
    await q('UPDATE users SET pass=? WHERE id=?', [hash(pw), req.params.id]);
    io.in('u:' + req.params.id).disconnectSockets(true); // পুরনো লগইন বাতিল
    await q('DELETE FROM push_subs WHERE user_id=?', [req.params.id]);
    res.json({ ok: 1 });
  }));

  app.post(A + '/users/:id/name', guard, wrap(async (req, res) => {
    const name = String((req.body || {}).name || '').trim().slice(0, 30);
    if (!name) return bad(res, 'নাম দিন');
    await q('UPDATE users SET name=? WHERE id=?', [name, req.params.id]);
    res.json({ ok: 1 });
  }));

  app.post(A + '/users/:id/ban', guard, wrap(async (req, res) => {
    if (req.params.id === ADMIN_ID) return bad(res, 'অ্যাডমিনকে ব্লক করা যাবে না');
    await q('UPDATE users SET banned=? WHERE id=?', [(req.body || {}).banned ? 1 : 0, req.params.id]);
    io.in('u:' + req.params.id).disconnectSockets(true);
    await q('DELETE FROM push_subs WHERE user_id=?', [req.params.id]);
    res.json({ ok: 1 });
  }));

  app.delete(A + '/users/:id', guard, wrap(async (req, res) => {
    const id = req.params.id;
    if (id === ADMIN_ID) return bad(res, 'অ্যাডমিনকে ডিলিট করা যাবে না');
    await db.batch([
      { sql: `DELETE FROM messages WHERE sender=? OR (chat_id LIKE 'dm:%' AND chat_id LIKE ?)`, args: [id, '%' + id + '%'] },
      { sql: `DELETE FROM reads WHERE user_id=? OR chat_id LIKE ?`, args: [id, 'dm:%' + id + '%'] },
      { sql: 'DELETE FROM files WHERE uploader=?', args: [id] },
      { sql: 'DELETE FROM push_subs WHERE user_id=?', args: [id] },
      { sql: 'DELETE FROM group_members WHERE user_id=?', args: [id] },
      { sql: 'DELETE FROM users WHERE id=?', args: [id] }
    ], 'write');
    io.in('u:' + id).disconnectSockets(true);
    res.json({ ok: 1 });
  }));

  /* কে কার সাথে কী কথা বলছে */
  app.get(A + '/chats', guard, wrap(async (req, res) => {
    const user = String(req.query.user || '').trim();
    const names = {};
    (await q('SELECT id,name FROM users')).rows.forEach(r => names[r.id] = r.name);
    const out = [];
    const dms = (await q(
      `SELECT chat_id,COUNT(*) c,MAX(ts) l FROM messages WHERE chat_id LIKE 'dm:%' ${user ? 'AND chat_id LIKE ?' : ''}
       GROUP BY chat_id ORDER BY l DESC LIMIT 300`, user ? ['%' + user + '%'] : [])).rows;
    for (const r of dms) {
      const ids = r.chat_id.split(':').slice(1);
      out.push({ id: r.chat_id, type: 'dm', title: ids.map(i => names[i] || i).join(' ↔ '), count: num(r.c), last: num(r.l) });
    }
    const gs = (await q(
      `SELECT g.id,g.name,(SELECT COUNT(*) FROM group_members WHERE group_id=g.id) mc,
        (SELECT COUNT(*) FROM messages WHERE chat_id='g:'||g.id) c,(SELECT MAX(ts) FROM messages WHERE chat_id='g:'||g.id) l
       FROM chat_groups g ${user ? 'WHERE g.id IN (SELECT group_id FROM group_members WHERE user_id=?)' : ''} LIMIT 300`,
      user ? [user] : [])).rows;
    for (const g of gs) out.push({ id: 'g:' + g.id, type: 'group', title: g.name, members: num(g.mc), count: num(g.c), last: num(g.l) });
    out.sort((a, b) => b.last - a.last);
    res.json(out);
  }));

  app.get(A + '/chat', guard, wrap(async (req, res) => {
    const chatId = String(req.query.id || '');
    const messages = (await q(
      `SELECT m.id,m.sender,COALESCE(u.name,m.sender) name,m.body,m.ts,m.file_id,m.file_name,m.file_mime,m.file_size,f.expires fexp
       FROM messages m LEFT JOIN users u ON u.id=m.sender LEFT JOIN files f ON f.id=m.file_id
       WHERE m.chat_id=? ORDER BY m.id DESC LIMIT 300`, [chatId])).rows.reverse()
      .map(r => ({ id: num(r.id), sender: r.sender, name: r.name, body: r.body, ts: num(r.ts),
        file: r.file_id ? { id: r.file_id, name: r.file_name, mime: r.file_mime, size: num(r.file_size), gone: !r.fexp || num(r.fexp) < Date.now() } : null }));
    let group = null;
    if (/^g:\d+$/.test(chatId)) {
      const gid = chatId.slice(2);
      const g = (await q('SELECT name FROM chat_groups WHERE id=?', [gid])).rows[0];
      const ms = (await q('SELECT u.id,u.name FROM group_members gm JOIN users u ON u.id=gm.user_id WHERE gm.group_id=?', [gid])).rows;
      group = { name: g ? g.name : '', members: ms.map(m => ({ id: m.id, name: m.name })) };
    }
    res.json({ messages, group });
  }));

  app.delete(A + '/messages/:id', guard, wrap(async (req, res) => {
    const m = (await q('SELECT chat_id FROM messages WHERE id=?', [req.params.id])).rows[0];
    if (!m) return res.json({ ok: 1 });
    await q('DELETE FROM files WHERE id=(SELECT file_id FROM messages WHERE id=?)', [req.params.id]);
    await q('DELETE FROM messages WHERE id=?', [req.params.id]);
    for (const u of await members(m.chat_id)) io.to('u:' + u).emit('message_deleted', { chatId: m.chat_id, id: num(req.params.id) });
    res.json({ ok: 1 });
  }));

  app.delete(A + '/chat', guard, wrap(async (req, res) => {
    const chatId = String(req.query.id || '');
    const mem = await members(chatId);
    await q('DELETE FROM files WHERE chat_id=?', [chatId]);
    await q('DELETE FROM messages WHERE chat_id=?', [chatId]);
    await q('DELETE FROM reads WHERE chat_id=?', [chatId]);
    if (/^g:\d+$/.test(chatId)) {
      await q('DELETE FROM group_members WHERE group_id=?', [chatId.slice(2)]);
      await q('DELETE FROM chat_groups WHERE id=?', [chatId.slice(2)]);
    }
    for (const u of mem) io.to('u:' + u).emit('chat_deleted', { chatId });
    res.json({ ok: 1 });
  }));

  /* গ্রুপ কন্ট্রোল */
  const gid = (req, res) => /^\d+$/.test(req.params.id) ? req.params.id : (bad(res, 'ভুল গ্রুপ'), null);

  app.post(A + '/groups/:id/rename', guard, wrap(async (req, res) => {
    const id = gid(req, res); if (!id) return;
    const name = String((req.body || {}).name || '').trim().slice(0, 40);
    if (!name) return bad(res, 'নাম দিন');
    await q('UPDATE chat_groups SET name=? WHERE id=?', [name, id]);
    for (const u of await members('g:' + id)) io.to('u:' + u).emit('chat_renamed', { chatId: 'g:' + id, title: name });
    res.json({ ok: 1 });
  }));

  app.post(A + '/groups/:id/members', guard, wrap(async (req, res) => {
    const id = gid(req, res); if (!id) return;
    const uid = String((req.body || {}).userId || '');
    if (!(await q('SELECT 1 FROM users WHERE id=?', [uid])).rows.length) return bad(res, 'এই নাম্বারে অ্যাকাউন্ট নেই');
    await q('INSERT OR IGNORE INTO group_members(group_id,user_id) VALUES(?,?)', [id, uid]);
    io.to('u:' + uid).emit('chat_added', { ...(await meta('g:' + id, uid)), last: null, unread: 0 });
    res.json({ ok: 1 });
  }));

  app.delete(A + '/groups/:id/members/:uid', guard, wrap(async (req, res) => {
    const id = gid(req, res); if (!id) return;
    await q('DELETE FROM group_members WHERE group_id=? AND user_id=?', [id, req.params.uid]);
    io.to('u:' + req.params.uid).emit('chat_deleted', { chatId: 'g:' + id });
    res.json({ ok: 1 });
  }));

  return { ensureAdmin };
};
