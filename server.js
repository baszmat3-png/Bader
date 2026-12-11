const path = require('path');
const express = require('express'), helmet = require('helmet'), rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs'), jwt = require('jsonwebtoken');
const { createClient } = require('@supabase/supabase-js');

const { SUPABASE_URL, SUPABASE_SERVICE_KEY, JWT_SECRET, ADMIN_PASSWORD } = process.env;
if (!SUPABASE_URL || !SUPABASE_SERVICE_KEY || !JWT_SECRET) { console.error('متغيرات البيئة ناقصة'); process.exit(1); }
const sb = createClient(SUPABASE_URL, SUPABASE_SERVICE_KEY, { auth: { persistSession: false } });
const PERMS = ['add', 'edit', 'del', 'att', 'rep', 'usr', 'crs', 'docs'];
const DOCS = { id_front: 1, id_back: 1, res_front: 1, res_back: 1, passport: 1, photo: 1 }, BUCKET = 'member-docs';
sb.storage.createBucket(BUCKET, { public: false }).then(() => {}, () => {}); // خاص: الوصول عبر روابط موقّعة مؤقتة فقط

const app = express();
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
const j200 = express.json({ limit: '200kb' }), j3m = express.json({ limit: '3mb' });
app.use((q, s, n) => /^\/api\/members\/[^/]+\/docs\//.test(q.path) ? n() : j200(q, s, n));
const ACT = { 'POST /members': 'إضافة فرد', 'PUT /members': 'تعديل فرد', 'DELETE /members': 'حذف فرد', 'POST /units': 'إضافة إدارية', 'DELETE /units': 'حذف إدارية', 'POST /activities': 'إضافة نشاط', 'DELETE /activities': 'حذف نشاط', 'POST /evals': 'إضافة تقييم', 'DELETE /evals': 'حذف تقييم', 'POST /users': 'إضافة مستخدم', 'PUT /users': 'تعديل مستخدم', 'DELETE /users': 'حذف مستخدم', 'POST /password': 'تغيير كلمة المرور', 'POST /teachers': 'إضافة معلم', 'DELETE /teachers': 'حذف معلم', 'POST /subjects': 'إضافة مادة', 'DELETE /subjects': 'حذف مادة', 'POST /courses': 'إضافة دورة', 'DELETE /courses': 'حذف دورة', 'POST /cevals': 'حفظ استمارة دورة', 'DELETE /cevals': 'حذف استمارة دورة' };
app.use('/api', (q, s, n) => {
  if (q.method !== 'GET') s.on('finish', () => {
    const a = q.path.split('/')[3] === 'docs' ? ({ POST: 'رفع مستمسك', DELETE: 'حذف مستمسك' })[q.method] : ACT[q.method + ' /' + q.path.split('/')[1]];
    if (a && s.statusCode < 400 && q.u) sb.from('audit_log').insert({ user_name: q.u.name, action: a, detail: String(q.ln || (q.body && (q.body.name || q.body.u)) || '').slice(0, 120) }).then(() => {});
  });
  n();
});
app.use('/api/login', rateLimit({ windowMs: 15 * 60e3, max: 15, message: { error: 'محاولات كثيرة، حاول لاحقاً' } }));
app.use(express.static(path.join(__dirname, 'public')));

const A = fn => (q, s) => fn(q, s).catch(e => { console.error(e); s.status(500).json({ error: 'خطأ في الخادم' }); });
const ok = r => { if (r.error) throw r.error; return r.data; };
const pub = x => ({ id: x.id, u: x.username, name: x.name, perms: x.perms || [], units: x.units || [], admin: x.is_admin });
const scope = u => (u.is_admin || !u.units.length) ? null : u.units;
const inScope = (u, unit) => { const a = scope(u); return !a || a.includes(unit); };
async function all(mk) { let out = [], i = 0; for (;;) { const r = ok(await mk().range(i, i + 999)); out = out.concat(r); if (r.length < 1000) return out; i += 1000; } }
const fail = (s, c, m) => s.status(c).json({ error: m });

// التحقق من الجلسة وتحميل المستخدم من القاعدة في كل طلب (تعديل الصلاحيات يسري فوراً)
const auth = perm => async (q, s, n) => {
  try {
    const t = jwt.verify((q.headers.authorization || '').slice(7), JWT_SECRET);
    const { data: u } = await sb.from('app_users').select('*').eq('id', t.id).maybeSingle();
    if (!u) return fail(s, 401, 'انتهت الجلسة');
    if (perm && !u.is_admin && !u.perms.includes(perm)) return fail(s, 403, 'لا تملك هذه الصلاحية');
    q.u = u; n();
  } catch (e) { fail(s, 401, 'انتهت الجلسة'); }
};

app.post('/api/login', A(async (q, s) => {
  const { u, p } = q.body || {};
  const { data: x } = await sb.from('app_users').select('*').eq('username', String(u || '')).maybeSingle();
  if (!x || !(await bcrypt.compare(String(p || ''), x.pass_hash))) return fail(s, 401, 'اسم المستخدم أو كلمة المرور غير صحيحة');
  s.json({ token: jwt.sign({ id: x.id }, JWT_SECRET, { expiresIn: '12h' }), me: pub(x) });
}));

app.get('/api/data', auth(), A(async (q, s) => {
  const al = scope(q.u);
  const units = ok(await sb.from('units').select('name').order('name')).map(x => x.name).filter(n => !al || al.includes(n));
  const members = (await all(() => { let x = sb.from('members').select('*').order('created_at'); if (al) x = x.in('unit', al); return x; })).map(m2f);
  let aq = sb.from('activities').select('*').order('date', { ascending: false }).limit(400); if (al) aq = aq.in('unit', ['الكل', ...al]);
  const acts = ok(await aq).map(a => ({ id: a.id, name: a.name, date: a.date, unit: a.unit, att: 1 }));
  const att = {};
  if (acts.length) (await all(() => sb.from('attendance').select('*').in('activity_id', acts.map(a => a.id)).order('activity_id')))
    .forEach(r => { (att[r.activity_id] = att[r.activity_id] || {})[r.member_id] = r.present ? 1 : 0; });
  const mset = new Set(members.map(m => m.id));
  const evals = (await all(() => sb.from('evaluations').select('*').order('date', { ascending: false }))).filter(e => mset.has(e.member_id)).map(e => ({ id: e.id, mid: e.member_id, date: e.date, score: e.score, note: e.note, by: e.by_name }));
  const users = (q.u.is_admin || q.u.perms.includes('usr')) ? ok(await sb.from('app_users').select('*').order('created_at')).map(pub) : [];
  const logs = q.u.is_admin ? ok(await sb.from('audit_log').select('*').order('at', { ascending: false }).limit(150)).map(l => ({ at: l.at, u: l.user_name, act: l.action, d: l.detail })) : [];
  // قسم الدورات: إن لم يُشغَّل الإصدار 3 من schema.sql تبقى بقية المنصة تعمل
  let courses = [], teachers = [], subjects = [], cevals = [];
  if (q.u.is_admin || q.u.perms.includes('crs')) try {
    courses = ok(await sb.from('courses').select('*').order('created_at', { ascending: false })).map(c => ({ id: c.id, name: c.name, date: c.date || '' }));
    teachers = ok(await sb.from('teachers').select('*').order('name'));
    subjects = ok(await sb.from('subjects').select('*').order('name'));
    cevals = (await all(() => sb.from('course_evals').select('*').order('created_at'))).filter(e => mset.has(e.member_id))
      .map(e => ({ id: e.id, cid: e.course_id, tid: e.teacher_id, sid: e.subject_id, mid: e.member_id, r: e.ratings || [], learned: e.learned || [], suggest: e.suggest || [], rec: e.recommend, why: e.why, by: e.by_name }));
  } catch (e) { console.error('الدورات:', e.message || e); }
  s.json({ units, members, acts, att, users, evals, logs, courses, teachers, subjects, cevals });
}));

// ---- الأفراد
const f2m = b => ({ name: String(b.name || '').trim(), type: String(b.type || '').includes('ابن') ? 'ابن مجاهد' : 'مجاهد', unit: b.unit, status: ['نشط', 'منقطع', 'منقول'].includes(b.status) ? b.status : 'نشط', phone: String(b.phone || '').slice(0, 30), role: String(b.role || '').slice(0, 80), addr: String(b.addr || ''), join_date: b.join || null, father_join: b.fjoin || null, father_id: b.fid || null, birth_date: b.birth || null, job: String(b.job || '').slice(0, 80), education: String(b.edu || '').slice(0, 120), rate: Math.min(5, Math.max(1, +b.rate || 3)), note: String(b.note || '') });
const m2f = m => ({ id: m.id, name: m.name, type: m.type, unit: m.unit, status: m.status, phone: m.phone, role: m.role, addr: m.addr, join: m.join_date || '', fjoin: m.father_join || '', fid: m.father_id, birth: m.birth_date || '', job: m.job || '', edu: m.education || '', rate: m.rate, note: m.note });

app.post('/api/members', auth('add'), A(async (q, s) => {
  const o = f2m(q.body);
  if (!o.name || !inScope(q.u, o.unit)) return fail(s, 400, 'بيانات غير صالحة');
  const r = await sb.from('members').insert(o).select().single();
  if (r.error) return fail(s, 400, 'تعذر الحفظ (تحقق من الإدارية)');
  s.json(m2f(r.data));
}));
app.put('/api/members/:id', auth('edit'), A(async (q, s) => {
  const { data: old } = await sb.from('members').select('unit').eq('id', q.params.id).maybeSingle();
  const o = f2m(q.body);
  if (!old || !o.name || !inScope(q.u, old.unit) || !inScope(q.u, o.unit)) return fail(s, 403, 'غير مسموح');
  const r = await sb.from('members').update(o).eq('id', q.params.id).select().single();
  if (r.error) return fail(s, 400, 'تعذر الحفظ');
  s.json(m2f(r.data));
}));
app.delete('/api/members/:id', auth('del'), A(async (q, s) => {
  const { data: old } = await sb.from('members').select('unit,name').eq('id', q.params.id).maybeSingle();
  if (!old || !inScope(q.u, old.unit)) return fail(s, 403, 'غير مسموح');
  q.ln = old.name; ok(await sb.from('members').delete().eq('id', q.params.id)); s.json({ ok: 1 });
}));
app.post('/api/members/bulk', auth('add'), A(async (q, s) => {
  const rows = Array.isArray(q.body.rows) ? q.body.rows.slice(0, 500) : [];
  const us = new Set(ok(await sb.from('units').select('name')).map(x => x.name)), good = [];
  rows.forEach(r => { const o = f2m({ ...r, fid: null, status: 'نشط', rate: 3 }); if (o.name && us.has(o.unit) && inScope(q.u, o.unit)) good.push(o); });
  if (good.length) ok(await sb.from('members').insert(good));
  q.ln = 'استيراد ' + good.length + ' فرد'; s.json({ added: good.length, skipped: rows.length - good.length });
}));

// ---- المستمسكات (صور الهوية والسكن والجواز والصورة الشخصية) — مخزنة بشكل خاص
const DOC = auth('docs');
const docMember = async (q, s) => { const { data: m } = await sb.from('members').select('unit,name').eq('id', q.params.id).maybeSingle(); if (!m || !inScope(q.u, m.unit)) { fail(s, 403, 'غير مسموح'); return null; } q.ln = m.name; return m; };
app.get('/api/members/:id/docs', DOC, A(async (q, s) => {
  if (!(await docMember(q, s))) return;
  const { data: files } = await sb.storage.from(BUCKET).list(q.params.id), out = {};
  for (const f of files || []) { const k = f.name.replace(/\.jpg$/, ''); if (!DOCS[k]) continue; const { data } = await sb.storage.from(BUCKET).createSignedUrl(q.params.id + '/' + f.name, 600); if (data) out[k] = data.signedUrl; }
  s.json(out);
}));
app.post('/api/members/:id/docs/:kind', DOC, j3m, A(async (q, s) => {
  if (!DOCS[q.params.kind]) return fail(s, 400, 'نوع غير صالح');
  if (!(await docMember(q, s))) return;
  const m = /^data:image\/jpeg;base64,([A-Za-z0-9+/=]+)$/.exec(String((q.body || {}).img || '')); if (!m) return fail(s, 400, 'صورة غير صالحة');
  const buf = Buffer.from(m[1], 'base64'); if (buf.length > 2.5e6) return fail(s, 400, 'الصورة كبيرة جداً');
  const r = await sb.storage.from(BUCKET).upload(q.params.id + '/' + q.params.kind + '.jpg', buf, { contentType: 'image/jpeg', upsert: true });
  if (r.error) return fail(s, 400, 'تعذر الرفع'); s.json({ ok: 1 });
}));
app.delete('/api/members/:id/docs/:kind', DOC, A(async (q, s) => {
  if (!DOCS[q.params.kind]) return fail(s, 400, 'نوع غير صالح');
  if (!(await docMember(q, s))) return;
  await sb.storage.from(BUCKET).remove([q.params.id + '/' + q.params.kind + '.jpg']); s.json({ ok: 1 });
}));

// ---- الإداريات (للمدير فقط)
const adminOnly = (q, s, n) => q.u.is_admin ? n() : fail(s, 403, 'للمدير فقط');
app.post('/api/units', auth(), adminOnly, A(async (q, s) => {
  const name = String(q.body.name || '').trim(); if (!name || name === 'الكل') return fail(s, 400, 'اسم غير صالح');
  const r = await sb.from('units').insert({ name }); if (r.error) return fail(s, 400, 'الإدارية موجودة');
  s.json({ ok: 1 });
}));
app.delete('/api/units/:name', auth(), adminOnly, A(async (q, s) => {
  const { count } = await sb.from('members').select('id', { count: 'exact', head: true }).eq('unit', q.params.name);
  if (count) return fail(s, 400, 'انقل الأفراد أولاً');
  ok(await sb.from('units').delete().eq('name', q.params.name)); s.json({ ok: 1 });
}));

// ---- النشاطات والحضور
app.post('/api/activities', auth('att'), A(async (q, s) => {
  const { name, date, unit } = q.body, n = String(name || '').trim();
  if (!n || !date || !(unit === 'الكل' ? !scope(q.u) : inScope(q.u, unit))) return fail(s, 400, 'بيانات غير صالحة أو خارج نطاقك');
  const r = await sb.from('activities').insert({ name: n, date, unit }).select().single();
  if (r.error) return fail(s, 400, 'تعذر الحفظ'); s.json({ id: r.data.id });
}));
app.put('/api/attendance', auth('att'), A(async (q, s) => {
  const { activity_id, member_id, present } = q.body;
  const { data: m } = await sb.from('members').select('unit').eq('id', member_id).maybeSingle();
  if (!m || !inScope(q.u, m.unit)) return fail(s, 403, 'غير مسموح');
  const r = await sb.from('attendance').upsert({ activity_id, member_id, present: !!present });
  if (r.error) return fail(s, 400, 'تعذر الحفظ'); s.json({ ok: 1 });
}));

app.delete('/api/activities/:id', auth('del'), A(async (q, s) => {
  const { data: a } = await sb.from('activities').select('unit,name').eq('id', q.params.id).maybeSingle();
  if (!a || !(a.unit === 'الكل' ? !scope(q.u) : inScope(q.u, a.unit))) return fail(s, 403, 'غير مسموح');
  q.ln = a.name; ok(await sb.from('activities').delete().eq('id', q.params.id)); s.json({ ok: 1 });
}));
app.put('/api/attendance/bulk', auth('att'), A(async (q, s) => {
  const { activity_id, present, member_ids } = q.body, set = new Set(Array.isArray(member_ids) ? member_ids : []), al = scope(q.u);
  const ms = (await all(() => { let x = sb.from('members').select('id,unit').order('id'); if (al) x = x.in('unit', al); return x; })).filter(m => set.has(m.id));
  if (ms.length) ok(await sb.from('attendance').upsert(ms.map(m => ({ activity_id, member_id: m.id, present: !!present }))));
  s.json({ ok: 1 });
}));

// ---- التقييمات
app.post('/api/evals', auth('edit'), A(async (q, s) => {
  const { member_id, score, note, date } = q.body;
  const { data: m } = await sb.from('members').select('unit,name').eq('id', member_id).maybeSingle();
  if (!m || !inScope(q.u, m.unit)) return fail(s, 403, 'غير مسموح');
  const sc = Math.min(5, Math.max(1, +score || 3));
  ok(await sb.from('evaluations').insert({ member_id, score: sc, note: String(note || '').slice(0, 500), date: date || new Date().toISOString().slice(0, 10), by_name: q.u.name }));
  ok(await sb.from('members').update({ rate: sc }).eq('id', member_id));
  q.ln = m.name; s.json({ ok: 1 });
}));
app.delete('/api/evals/:id', auth('del'), A(async (q, s) => {
  const { data: e } = await sb.from('evaluations').select('member_id').eq('id', q.params.id).maybeSingle();
  const { data: m } = e ? await sb.from('members').select('unit,name').eq('id', e.member_id).maybeSingle() : {};
  if (!m || !inScope(q.u, m.unit)) return fail(s, 403, 'غير مسموح');
  ok(await sb.from('evaluations').delete().eq('id', q.params.id));
  const { data: last } = await sb.from('evaluations').select('score').eq('member_id', e.member_id).order('date', { ascending: false }).order('created_at', { ascending: false }).limit(1);
  if (last && last[0]) ok(await sb.from('members').update({ rate: last[0].score }).eq('id', e.member_id));
  q.ln = m.name; s.json({ ok: 1 });
}));

// ---- الدورات: المعلمون والمواد والاستمارات
const CR = auth('crs');
app.post('/api/teachers', CR, A(async (q, s) => {
  const name = String(q.body.name || '').trim().slice(0, 120); if (!name) return fail(s, 400, 'اسم غير صالح');
  const r = await sb.from('teachers').insert({ name }).select().single(); if (r.error) return fail(s, 400, 'المعلم موجود مسبقاً');
  s.json(r.data);
}));
app.delete('/api/teachers/:id', CR, A(async (q, s) => {
  const { data: t } = await sb.from('teachers').select('name').eq('id', q.params.id).maybeSingle(); if (!t) return fail(s, 404, 'غير موجود');
  q.ln = t.name; ok(await sb.from('teachers').delete().eq('id', q.params.id)); s.json({ ok: 1 });
}));
app.post('/api/subjects', CR, A(async (q, s) => {
  const name = String(q.body.name || '').trim().slice(0, 160); if (!name || !q.body.teacher_id) return fail(s, 400, 'بيانات غير صالحة');
  const r = await sb.from('subjects').insert({ teacher_id: q.body.teacher_id, name }).select().single(); if (r.error) return fail(s, 400, 'المادة موجودة لهذا المعلم');
  s.json(r.data);
}));
app.delete('/api/subjects/:id', CR, A(async (q, s) => {
  const { data: t } = await sb.from('subjects').select('name').eq('id', q.params.id).maybeSingle(); if (!t) return fail(s, 404, 'غير موجود');
  q.ln = t.name; ok(await sb.from('subjects').delete().eq('id', q.params.id)); s.json({ ok: 1 });
}));
app.post('/api/courses', CR, A(async (q, s) => {
  const name = String(q.body.name || '').trim().slice(0, 160); if (!name) return fail(s, 400, 'اسم غير صالح');
  const r = await sb.from('courses').insert({ name, date: q.body.date || null }).select().single(); if (r.error) return fail(s, 400, 'تعذر الحفظ');
  s.json(r.data);
}));
app.delete('/api/courses/:id', CR, A(async (q, s) => {
  const { data: t } = await sb.from('courses').select('name').eq('id', q.params.id).maybeSingle(); if (!t) return fail(s, 404, 'غير موجود');
  q.ln = t.name; ok(await sb.from('courses').delete().eq('id', q.params.id)); s.json({ ok: 1 });
}));
app.post('/api/cevals', CR, A(async (q, s) => {
  const b = q.body || {};
  const { data: m } = await sb.from('members').select('unit,name').eq('id', b.member_id).maybeSingle();
  if (!m || !inScope(q.u, m.unit)) return fail(s, 403, 'غير مسموح');
  const { data: sj } = await sb.from('subjects').select('id,teacher_id').eq('id', b.subject_id).maybeSingle();
  const { data: co } = await sb.from('courses').select('id').eq('id', b.course_id).maybeSingle();
  if (!sj || !co) return fail(s, 400, 'الدورة أو المادة غير صالحة');
  const arr = (x, n) => Array.from({ length: n }, (_, i) => String((Array.isArray(x) && x[i]) || '').slice(0, 300));
  const ratings = Array.from({ length: 17 }, (_, i) => { const v = +(Array.isArray(b.ratings) ? b.ratings[i] : 0); return v >= 1 && v <= 4 ? v : 0; });
  const row = { course_id: co.id, subject_id: sj.id, teacher_id: sj.teacher_id, member_id: b.member_id, ratings, learned: arr(b.learned, 3), suggest: arr(b.suggest, 3), recommend: ['نعم', 'لا'].includes(b.recommend) ? b.recommend : '', why: String(b.why || '').slice(0, 500), by_name: q.u.name };
  const r = await sb.from('course_evals').upsert(row, { onConflict: 'course_id,subject_id,member_id' });
  if (r.error) return fail(s, 400, 'تعذر الحفظ'); q.ln = m.name; s.json({ ok: 1 });
}));
app.delete('/api/cevals/:id', CR, A(async (q, s) => {
  const { data: e } = await sb.from('course_evals').select('member_id').eq('id', q.params.id).maybeSingle();
  const { data: m } = e ? await sb.from('members').select('unit,name').eq('id', e.member_id).maybeSingle() : {};
  if (!m || !inScope(q.u, m.unit)) return fail(s, 403, 'غير مسموح');
  q.ln = m.name; ok(await sb.from('course_evals').delete().eq('id', q.params.id)); s.json({ ok: 1 });
}));

// ---- الحساب
app.post('/api/password', auth(), A(async (q, s) => {
  const { old, new: nw } = q.body || {};
  if (String(nw || '').length < 6) return fail(s, 400, 'كلمة المرور الجديدة قصيرة (6 أحرف فأكثر)');
  if (!(await bcrypt.compare(String(old || ''), q.u.pass_hash))) return fail(s, 400, 'كلمة المرور الحالية غير صحيحة');
  ok(await sb.from('app_users').update({ pass_hash: await bcrypt.hash(String(nw), 10) }).eq('id', q.u.id)); s.json({ ok: 1 });
}));

// ---- المستخدمون
const cleanU = (b, actor) => {
  let perms = (Array.isArray(b.perms) ? b.perms : []).filter(p => PERMS.includes(p));
  if (!actor.is_admin) perms = perms.filter(p => p !== 'usr'); // غير المدير لا يمنح صلاحية إدارة المستخدمين
  return { name: String(b.name || '').trim(), username: String(b.u || '').trim(), perms, units: Array.isArray(b.units) ? b.units.map(String) : [] };
};
app.post('/api/users', auth('usr'), A(async (q, s) => {
  const o = cleanU(q.body, q.u), p = String(q.body.p || '');
  if (!o.name || !o.username || p.length < 6) return fail(s, 400, 'أكمل الحقول (كلمة المرور 6 أحرف فأكثر)');
  o.pass_hash = await bcrypt.hash(p, 10);
  const r = await sb.from('app_users').insert(o).select().single();
  if (r.error) return fail(s, 400, r.error.code === '23505' ? 'اسم المستخدم مستخدم' : 'تعذر الحفظ');
  s.json(pub(r.data));
}));
app.put('/api/users/:id', auth('usr'), A(async (q, s) => {
  const { data: t } = await sb.from('app_users').select('*').eq('id', q.params.id).maybeSingle();
  if (!t) return fail(s, 404, 'غير موجود');
  if (t.is_admin && !q.u.is_admin) return fail(s, 403, 'لا يمكنك تعديل حساب المدير');
  const o = cleanU(q.body, q.u), p = String(q.body.p || '');
  if (!o.name || !o.username) return fail(s, 400, 'أكمل الحقول');
  if (t.is_admin) { o.perms = PERMS; o.units = []; }
  if (p) { if (p.length < 6) return fail(s, 400, 'كلمة المرور قصيرة'); o.pass_hash = await bcrypt.hash(p, 10); }
  const r = await sb.from('app_users').update(o).eq('id', t.id).select().single();
  if (r.error) return fail(s, 400, r.error.code === '23505' ? 'اسم المستخدم مستخدم' : 'تعذر الحفظ');
  s.json(pub(r.data));
}));
app.delete('/api/users/:id', auth('usr'), A(async (q, s) => {
  if (q.params.id === q.u.id) return fail(s, 400, 'لا يمكن حذف حسابك');
  const { data: t } = await sb.from('app_users').select('is_admin').eq('id', q.params.id).maybeSingle();
  if (!t) return fail(s, 404, 'غير موجود');
  if (t.is_admin && !q.u.is_admin) return fail(s, 403, 'غير مسموح');
  ok(await sb.from('app_users').delete().eq('id', q.params.id)); s.json({ ok: 1 });
}));

// إنشاء حساب المدير عند أول تشغيل من ADMIN_PASSWORD
(async () => {
  const { count } = await sb.from('app_users').select('id', { count: 'exact', head: true });
  if (!count) {
    if (!ADMIN_PASSWORD || ADMIN_PASSWORD.length < 8) { console.error('ضع ADMIN_PASSWORD (8 أحرف فأكثر) لإنشاء المدير'); process.exit(1); }
    ok(await sb.from('app_users').insert({ username: 'admin', pass_hash: await bcrypt.hash(ADMIN_PASSWORD, 10), name: 'المدير العام', perms: PERMS, units: [], is_admin: true }));
    console.log('تم إنشاء المدير: admin');
  }
  app.listen(process.env.PORT || 3000, () => console.log('يعمل'));
})();
