const path = require('path');
const express = require('express'), helmet = require('helmet'), rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs'), jwt = require('jsonwebtoken');
const { createClient } = require('@supabase/supabase-js'), crypto = require('crypto');

const { SUPABASE_URL, SUPABASE_SERVICE_KEY, JWT_SECRET, ADMIN_PASSWORD } = process.env;
if (!SUPABASE_URL || !SUPABASE_SERVICE_KEY || !JWT_SECRET) { console.error('متغيرات البيئة ناقصة'); process.exit(1); }
const sb = createClient(SUPABASE_URL, SUPABASE_SERVICE_KEY, { auth: { persistSession: false } });
const PERMS = ['add', 'edit', 'del', 'att', 'rep', 'usr', 'crs', 'docs', 'req'];
const DOCS = { id_front: 1, id_back: 1, res_front: 1, res_back: 1, passport: 1, photo: 1 }, BUCKET = 'member-docs';
sb.storage.createBucket(BUCKET, { public: false }).then(() => {}, () => {}); // خاص: الوصول عبر روابط موقّعة مؤقتة فقط
const LINK_DAYS = 36500 /* الرابط بلا مدة انتهاء: يبقى صالحاً حتى يجدّده الموظف أو يلغيه */, MAX_FAILS = 5, MS = JWT_SECRET + ':member'; // رابط العضو: مدته، المحاولات الخاطئة المسموحة، وسر توقيع منفصل عن جلسات الموظفين

const app = express();
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
const j200 = express.json({ limit: '200kb' }), j3m = express.json({ limit: '3mb' }), j8m = express.json({ limit: '8mb' });
app.use((q, s, n) => /^\/api\/((members\/[^/]+|m|portal)\/docs\/|(m|portal)\/requests)/.test(q.path) ? n() : j200(q, s, n));
const ACT = { 'POST /members': 'إضافة فرد', 'PUT /members': 'تعديل فرد', 'DELETE /members': 'حذف فرد', 'POST /units': 'إضافة إدارية', 'DELETE /units': 'حذف إدارية', 'POST /activities': 'إضافة نشاط', 'DELETE /activities': 'حذف نشاط', 'POST /evals': 'إضافة تقييم', 'DELETE /evals': 'حذف تقييم', 'POST /users': 'إضافة مستخدم', 'PUT /users': 'تعديل مستخدم', 'DELETE /users': 'حذف مستخدم', 'POST /password': 'تغيير كلمة المرور', 'POST /teachers': 'إضافة معلم', 'DELETE /teachers': 'حذف معلم', 'POST /subjects': 'إضافة مادة', 'DELETE /subjects': 'حذف مادة', 'POST /courses': 'إضافة دورة', 'DELETE /courses': 'حذف دورة', 'POST /cevals': 'حفظ استمارة دورة', 'DELETE /cevals': 'حذف استمارة دورة', 'POST /mlinks': 'إنشاء رابط عضو', 'DELETE /mlinks': 'إلغاء رابط عضو', 'PUT /requests': 'تحديث طلب عضو', 'POST /signups': 'معالجة طلب انتساب', 'POST /medits': 'معالجة طلب تعديل بيانات', 'DELETE /requests': 'حذف طلب عضو' };
app.use('/api', (q, s, n) => {
  if (q.method !== 'GET') s.on('finish', () => {
    const a = q.path.split('/')[3] === 'docs' ? ({ POST: 'رفع مستمسك', DELETE: 'حذف مستمسك' })[q.method] : ACT[q.method + ' /' + q.path.split('/')[1]];
    if (a && s.statusCode < 400 && q.u) sb.from('audit_log').insert({ user_name: q.u.name, action: a, detail: String(q.ln || (q.body && (q.body.name || q.body.u)) || '').slice(0, 120) }).then(() => {});
  });
  n();
});
app.use('/api/login', rateLimit({ windowMs: 15 * 60e3, max: 20, skipSuccessfulRequests: true, message: { error: 'محاولات كثيرة، حاول لاحقاً' } }));
app.use('/api/portal', rateLimit({ windowMs: 15 * 60e3, max: 10, skipSuccessfulRequests: true, message: { error: 'محاولات كثيرة، حاول بعد 15 دقيقة' } })); // الأخطاء فقط تُحتسب لكل جهاز
app.use('/api/portal', rateLimit({ windowMs: 60 * 60e3, max: 400, keyGenerator: () => 'all', validate: false, skip: q => q.path.startsWith('/docs') || q.path.startsWith('/requests'), message: { error: 'ضغط كبير على البوابة، حاول لاحقاً' } })); // سقف عام ضد التخمين الموزّع
app.use('/api/portal/requests', rateLimit({ windowMs: 15 * 60e3, max: 30, message: { error: 'طلبات كثيرة، حاول لاحقاً' } }));
app.use('/api/portal/docs', rateLimit({ windowMs: 15 * 60e3, max: 60, message: { error: 'طلبات كثيرة، حاول لاحقاً' } }));
app.use('/api/m/verify', rateLimit({ windowMs: 15 * 60e3, max: 20, message: { error: 'محاولات كثيرة، حاول لاحقاً' } }));
app.use('/api/m', rateLimit({ windowMs: 15 * 60e3, max: 300, message: { error: 'طلبات كثيرة، حاول لاحقاً' } }), (q, s, n) => { s.set('Cache-Control', 'no-store'); n(); });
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
  let t; try { t = jwt.verify((q.headers.authorization || '').slice(7), JWT_SECRET); } catch (e) { return fail(s, 401, 'انتهت الجلسة'); }
  let r; try { r = await sb.from('app_users').select('*').eq('id', t.id).maybeSingle(); } catch (e) { return fail(s, 503, 'تعذر الاتصال بالقاعدة، حاول بعد لحظات'); }
  if (r.error) return fail(s, 503, 'تعذر الاتصال بالقاعدة، حاول بعد لحظات'); // خلل مؤقت في القاعدة لا يعني انتهاء الجلسة، فلا يُخرج المستخدم
  const u = r.data; if (!u) return fail(s, 401, 'انتهت الجلسة');
  if (perm && !u.is_admin && !u.perms.includes(perm)) return fail(s, 403, 'لا تملك هذه الصلاحية');
  q.u = u; n();
};

app.post('/api/login', A(async (q, s) => {
  const { u, p } = q.body || {};
  const { data: x } = await sb.from('app_users').select('*').eq('username', String(u || '')).maybeSingle();
  if (!x || !(await bcrypt.compare(String(p || ''), x.pass_hash))) return fail(s, 401, 'اسم المستخدم أو كلمة المرور غير صحيحة');
  audit(x.name, 'تسجيل دخول', (q.body || {}).r ? 'مع التذكر' : '');
  s.json({ token: jwt.sign({ id: x.id }, JWT_SECRET, { expiresIn: '365d' }), me: pub(x) }); // الدخول محفوظ سنة كاملة
}));
// عدّاد الطلبات المعلّقة لكل قسم يملك الموظف صلاحيته (تستعلم عنه اللوحة دورياً لتحديث نفسها تلقائياً)
app.get('/api/pending', auth(), A(async (q, s) => {
  s.set('Cache-Control', 'no-store');
  const can = p => q.u.is_admin || (q.u.perms || []).includes(p), al = scope(q.u), inS = rows => rows.filter(x => x.members && (!al || al.includes(x.members.unit))).length, r = {};
  if (can('add')) r.reg = ok(await sb.from('member_signups').select('id').eq('status', 'جديد')).length;
  if (can('edit')) r.edt = inS(ok(await sb.from('member_edits').select('id,members(unit)').eq('status', 'جديد')));
  if (can('req')) r.req = inS(ok(await sb.from('member_requests').select('id,members(unit)').eq('status', 'جديد')));
  if (can('crs')) { const c = await sb.from('course_regs').select('*', { count: 'exact', head: true }); if (c.error) throw c.error; r.crs = c.count || 0; }
  s.json(r);
}));

app.get('/api/me', auth(), (q, s) => s.json({ me: pub(q.u) })); // استعادة الجلسة المحفوظة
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
  let courses = [], teachers = [], subjects = [], cevals = [], cregs = [];
  if (q.u.is_admin || q.u.perms.includes('crs')) try {
    courses = ok(await sb.from('courses').select('*').order('created_at', { ascending: false })).map(c => ({ id: c.id, name: c.name, date: c.date || '' }));
    teachers = ok(await sb.from('teachers').select('*').order('name'));
    subjects = ok(await sb.from('subjects').select('*').order('name'));
    cevals = (await all(() => sb.from('course_evals').select('*').order('created_at'))).filter(e => mset.has(e.member_id))
      .map(e => ({ id: e.id, cid: e.course_id, tid: e.teacher_id, sid: e.subject_id, mid: e.member_id, r: e.ratings || [], learned: e.learned || [], suggest: e.suggest || [], rec: e.recommend, why: e.why, by: e.by_name }));
    cregs = (await all(() => sb.from('course_regs').select('*').order('created_at'))).filter(e => mset.has(e.member_id)).map(e => ({ cid: e.course_id, mid: e.member_id }));
  } catch (e) { console.error('الدورات:', e.message || e); }
  s.json({ units, members, acts, att, users, evals, logs, courses, teachers, subjects, cevals, cregs });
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
const audit = (user, action, detail) => sb.from('audit_log').insert({ user_name: user, action, detail: String(detail || '').slice(0, 120) }).then(() => {}, () => {});
async function docUrls(id) { // روابط موقّتة (10 دقائق) لصور العضو
  const { data: files } = await sb.storage.from(BUCKET).list(id), out = {};
  for (const f of files || []) { const k = f.name.replace(/\.jpg$/, ''); if (!Object.hasOwn(DOCS, k)) continue; const { data } = await sb.storage.from(BUCKET).createSignedUrl(id + '/' + f.name, 600); if (data) out[k] = data.signedUrl; }
  return out;
}
async function docSave(id, kind, img) { // يعيد رسالة الخطأ أو null عند النجاح
  const m = /^data:image\/jpeg;base64,([A-Za-z0-9+/=]+)$/.exec(String(img || '')); if (!m) return 'صورة غير صالحة';
  const buf = Buffer.from(m[1], 'base64'); if (buf.length > 2.5e6) return 'الصورة كبيرة جداً';
  if (buf[0] !== 0xFF || buf[1] !== 0xD8) return 'صورة غير صالحة';
  const r = await sb.storage.from(BUCKET).upload(id + '/' + kind + '.jpg', buf, { contentType: 'image/jpeg', upsert: true });
  return r.error ? 'تعذر الرفع' : null;
}
app.get('/api/members/:id/docs', DOC, A(async (q, s) => {
  if (!(await docMember(q, s))) return;
  audit(q.u.name, 'عرض مستمسكات', q.ln);
  s.json(await docUrls(q.params.id));
}));
app.post('/api/members/:id/docs/:kind', DOC, j3m, A(async (q, s) => {
  if (!DOCS[q.params.kind]) return fail(s, 400, 'نوع غير صالح');
  if (!(await docMember(q, s))) return;
  const e = await docSave(q.params.id, q.params.kind, (q.body || {}).img); if (e) return fail(s, 400, e); s.json({ ok: 1 });
}));
app.delete('/api/members/:id/docs/:kind', DOC, A(async (q, s) => {
  if (!DOCS[q.params.kind]) return fail(s, 400, 'نوع غير صالح');
  if (!(await docMember(q, s))) return;
  await sb.storage.from(BUCKET).remove([q.params.id + '/' + q.params.kind + '.jpg']); s.json({ ok: 1 });
}));

// ---- رابط العضو الخاص (public/member.html#الرمز)
// الرمز عشوائي طويل يُحفظ مجزّأً (SHA-256) فقط، ولا يُعرض إلا لحظة إنشائه. يُفتح بآخر 4 أرقام من هاتف العضو، وله مدة ومحاولات محدودة.
const hashT = t => crypto.createHash('sha256').update(String(t || '')).digest('hex');
const last4 = p => String(p || '').replace(/[٠-٩]/g, d => '٠١٢٣٤٥٦٧٨٩'.indexOf(d)).replace(/[۰-۹]/g, d => '۰۱۲۳۴۵۶۷۸۹'.indexOf(d)).replace(/\D/g, '').slice(-4); // يقبل الأرقام العربية والفارسية
const linkMember = async (q, s) => { const { data: m } = await sb.from('members').select('unit,name,phone').eq('id', q.params.id).maybeSingle(); if (!m || !inScope(q.u, m.unit)) { fail(s, 403, 'غير مسموح'); return null; } q.ln = m.name; return m; };
app.get('/api/mlinks/:id', auth('edit'), A(async (q, s) => {
  if (!(await linkMember(q, s))) return;
  const { data: l } = await sb.from('member_links').select('expires_at,fails').eq('member_id', q.params.id).maybeSingle();
  s.json(l ? { exists: true, exp: l.expires_at, locked: l.fails >= MAX_FAILS } : { exists: false });
}));
app.post('/api/mlinks/:id', auth('edit'), A(async (q, s) => { // إنشاء أو تجديد (الرابط السابق يبطل)
  const m = await linkMember(q, s); if (!m) return;
  if (last4(m.phone).length < 4) return fail(s, 400, 'سجّل رقم هاتف العضو (4 أرقام على الأقل) قبل إنشاء الرابط');
  const t = crypto.randomBytes(32).toString('base64url'), exp = new Date(Date.now() + LINK_DAYS * 864e5).toISOString();
  ok(await sb.from('member_links').upsert({ member_id: q.params.id, token_hash: hashT(t), expires_at: exp, fails: 0, created_by: q.u.name, created_at: new Date().toISOString() }, { onConflict: 'member_id' }));
  s.json({ t, exp });
}));
app.delete('/api/mlinks/:id', auth('edit'), A(async (q, s) => {
  if (!(await linkMember(q, s))) return;
  ok(await sb.from('member_links').delete().eq('member_id', q.params.id)); s.json({ ok: 1 });
}));

// جلسة العضو: تُمنح بعد التحقق، وتُفحص من القاعدة في كل طلب (الإلغاء والانتهاء والقفل تسري فوراً)
const mauth = async (q, s, n) => {
  try {
    const tk = (q.headers.authorization || '').slice(7); let t;
    try { t = jwt.verify(tk, MS); } catch (e) { // جلسة البحث (بدون رابط خاص)
      const x = jwt.verify(tk, MS + ':s'); const { data: m } = await sb.from('members').select('name').eq('id', x.m).maybeSingle();
      if (!m) return fail(s, 401, 'انتهت الجلسة'); q.l = { member_id: x.m, expires_at: new Date(x.exp * 1000).toISOString() }; q.mn = m.name + ' (عضو)'; return n();
    }
    const { data: l } = await sb.from('member_links').select('*').eq('id', t.l).maybeSingle();
    if (!l || l.fails >= MAX_FAILS) return fail(s, 401, 'انتهت الجلسة أو الرابط');
    const { data: m } = await sb.from('members').select('name').eq('id', l.member_id).maybeSingle();
    if (!m) return fail(s, 401, 'انتهت الجلسة أو الرابط');
    q.l = l; q.mn = m.name + ' (عضو)'; n();
  } catch (e) { fail(s, 401, 'انتهت الجلسة'); }
};
app.post('/api/m/verify', A(async (q, s) => {
  const { t, p } = q.body || {};
  const { data: l } = await sb.from('member_links').select('*').eq('token_hash', hashT(t)).maybeSingle();
  if (!l) return fail(s, 404, 'الرابط غير صالح أو ملغى. اطلب رابطاً جديداً من الموظف');
  const n = ok(await sb.rpc('member_link_fail', { lid: l.id })); // يُحتسب الخطأ قبل المقارنة وبشكل ذرّي، فلا تنفع الطلبات المتوازية
  if (n > MAX_FAILS) return fail(s, 423, 'تم قفل الرابط بعد محاولات خاطئة. اطلب رابطاً جديداً من الموظف');
  const { data: m } = await sb.from('members').select('phone,name').eq('id', l.member_id).maybeSingle(), d = last4(m && m.phone);
  if (d.length < 4 || last4(p) !== d) {
    if (n === MAX_FAILS) audit('النظام', 'قفل رابط عضو', m && m.name);
    return fail(s, 401, n >= MAX_FAILS ? 'تم قفل الرابط بعد محاولات خاطئة. اطلب رابطاً جديداً من الموظف' : 'الأرقام غير صحيحة. المحاولات المتبقية: ' + (MAX_FAILS - n));
  }
  ok(await sb.from('member_links').update({ fails: 0 }).eq('id', l.id));
  audit(m.name + ' (عضو)', 'دخول عبر رابط العضو', '');
  s.json({ token: jwt.sign({ l: l.id }, MS, { expiresIn: '2h' }) });
}));
app.get('/api/m/me', mauth, A(async (q, s) => {
  const { data: m } = await sb.from('members').select('name,phone,addr,job,education,unit,status').eq('id', q.l.member_id).maybeSingle();
  const evals = ok(await sb.from('evaluations').select('date,score,note').eq('member_id', q.l.member_id).order('date', { ascending: false }).limit(100));
  const ed = ok(await sb.from('member_edits').select('status,changes,created_at,handled_at').eq('member_id', q.l.member_id).order('created_at', { ascending: false }).limit(1))[0];
  const edit = ed && (ed.status === 'جديد' || (ed.handled_at && Date.now() - new Date(ed.handled_at) < 7 * 864e5)) ? { status: ed.status, changes: ed.changes, at: ed.created_at } : null; // الطلب المعلّق، أو نتيجة آخر طلب خلال 7 أيام
  s.json({ name: m.name, phone: m.phone || '', addr: m.addr || '', job: m.job || '', edu: m.education || '', unit: m.unit, evals, edit, docsOn: await portalDocsOn() });
}));
// تعديل البيانات لا يُحفظ مباشرة: يُنشأ طلب (القديم ← الجديد) ينتظر موافقة الإدارة. طلب معلّق واحد لكل عضو، والجديد يحلّ محله.
const EF = { name: 'الاسم', phone: 'الهاتف', addr: 'السكن', job: 'المهنة', education: 'التحصيل الدراسي' };
app.put('/api/m/me', mauth, A(async (q, s) => {
  const b = q.body || {}, nw = { name: String(b.name || '').trim().replace(/\s+/g, ' ').slice(0, 120), phone: String(b.phone || '').trim().slice(0, 30), addr: String(b.addr || '').trim().slice(0, 300), job: String(b.job || '').trim().slice(0, 80), education: String(b.edu || '').trim().slice(0, 120) };
  if (!nw.name) return fail(s, 400, 'اكتب اسمك');
  if (last4(nw.phone).length < 4) return fail(s, 400, 'رقم الهاتف غير صالح (يلزم 4 أرقام على الأقل)');
  const { data: cur } = await sb.from('members').select('name,phone,addr,job,education').eq('id', q.l.member_id).maybeSingle(); if (!cur) return fail(s, 404, 'العضو غير موجود');
  const ch = {}; for (const k of Object.keys(EF)) { const o = String(cur[k] || '').trim(); if (o !== nw[k]) ch[k] = { from: o, to: nw[k] }; }
  if (!Object.keys(ch).length) return fail(s, 400, 'لم تغيّر أي بيانات');
  const pend = ok(await sb.from('member_edits').select('id').eq('member_id', q.l.member_id).eq('status', 'جديد').limit(1))[0];
  if (pend) ok(await sb.from('member_edits').update({ changes: ch, created_at: new Date().toISOString() }).eq('id', pend.id));
  else ok(await sb.from('member_edits').insert({ member_id: q.l.member_id, changes: ch }));
  audit(q.mn, 'طلب تعديل بيانات', cur.name); s.json({ ok: 1 });
}));
app.get('/api/m/docs', mauth, A(async (q, s) => s.json((await portalDocsOn()) ? await docUrls(q.l.member_id) : {}))); // المفتاح مطفأ: لا صور ولا روابط
app.post('/api/m/docs/:kind', mauth, j3m, A(async (q, s) => {
  if (!(await portalDocsOn())) return fail(s, 403, 'قسم المستمسكات غير مفعّل حالياً');
  if (!Object.hasOwn(DOCS, q.params.kind)) return fail(s, 400, 'نوع غير صالح');
  const e = await docSave(q.l.member_id, q.params.kind, (q.body || {}).img); if (e) return fail(s, 400, e);
  audit(q.mn, 'رفع مستمسك', q.params.kind); s.json({ ok: 1 });
}));
// الدورات: التقديم مفتوح للدورة التي لم يمضِ تاريخها (أو بلا تاريخ)
const openC = c => !c.date || c.date >= new Date().toISOString().slice(0, 10);
app.get('/api/m/courses', mauth, A(async (q, s) => {
  const cs = ok(await sb.from('courses').select('*').order('date', { ascending: false })), mine = new Set(ok(await sb.from('course_regs').select('course_id').eq('member_id', q.l.member_id)).map(r => r.course_id));
  s.json(cs.map(c => ({ id: c.id, name: c.name, date: c.date || '', open: openC(c), applied: mine.has(c.id) })));
}));
app.post('/api/m/courses/:id', mauth, A(async (q, s) => {
  const { data: c } = await sb.from('courses').select('id,name,date').eq('id', q.params.id).maybeSingle();
  if (!c || !openC(c)) return fail(s, 400, 'التقديم على هذه الدورة مغلق');
  ok(await sb.from('course_regs').upsert({ course_id: c.id, member_id: q.l.member_id }, { onConflict: 'course_id,member_id', ignoreDuplicates: true }));
  audit(q.mn, 'تقديم على دورة', c.name); s.json({ ok: 1 });
}));
app.delete('/api/m/courses/:id', mauth, A(async (q, s) => {
  const { data: c } = await sb.from('courses').select('id,name,date').eq('id', q.params.id).maybeSingle();
  if (!c || !openC(c)) return fail(s, 400, 'لا يمكن إلغاء التقديم بعد انتهاء الدورة');
  ok(await sb.from('course_regs').delete().eq('course_id', c.id).eq('member_id', q.l.member_id));
  audit(q.mn, 'إلغاء تقديم على دورة', c.name); s.json({ ok: 1 });
}));

// ---- البوابة الموحّدة للأعضاء: رابط واحد للجميع (public/portal.html)، الدخول بالاسم الكامل + رقم الهاتف.
// للقراءة فقط: بياناته وتقييماته والدورات. لا مستمسكات ولا تعديل. رسالة الخطأ واحدة حتى لا يُعرف أيهما الخطأ.
const PS = JWT_SECRET + ':portal'; // سر توقيع جلسة البوابة (30 دقيقة) منفصل عن جلسات الموظفين والروابط الخاصة
const portalDocsOn = async () => { const { data } = await sb.from('app_settings').select('value').eq('key', 'portal_docs').maybeSingle(); return !!data && data.value === true; };
async function docStatus(id) { // أي المستمسكات مرفوعة فقط، بلا صور ولا روابط
  const { data: files } = await sb.storage.from(BUCKET).list(id), out = {};
  for (const f of files || []) { const k = f.name.replace(/\.jpg$/, ''); if (Object.hasOwn(DOCS, k)) out[k] = true; }
  return out;
}
const nameKey = n => String(n || '').replace(/[\u064B-\u0652\u0640]/g, '').replace(/[أإآٱ]/g, 'ا').replace(/ى/g, 'ي').replace(/ة/g, 'ه').replace(/\s+/g, ' ').trim().toLowerCase();
const digits = p => String(p || '').replace(/[٠-٩]/g, d => '٠١٢٣٤٥٦٧٨٩'.indexOf(d)).replace(/[۰-۹]/g, d => '۰۱۲۳۴۵۶۷۸۹'.indexOf(d)).replace(/\D/g, '');
app.post('/api/portal', A(async (q, s) => {
  s.set('Cache-Control', 'no-store');
  const nk = nameKey((q.body || {}).name), ph = digits((q.body || {}).phone), pk = ph.slice(-10), full = ph.length > 0; // الهاتف اختياري: بدونه تُعرض بيانات محدودة
  const bad = () => fail(s, 401, full ? 'الاسم أو رقم الهاتف غير مطابق لما هو مسجّل. اكتب الاسم الكامل كما في السجل ورقم هاتفك المسجّل' : 'الاسم غير مطابق لما هو مسجّل. اكتب الاسم الكامل كما في السجل (أو أضف رقم هاتفك)');
  if (nk.split(' ').length < 3 || nk.length > 120 || (full && pk.length < 10)) return bad();
  const c = await all(() => sb.from('members').select('id,name,phone,addr,job,education,unit').order('id'));
  const hit = c.filter(m => nameKey(m.name) === nk && (!full || digits(m.phone).slice(-10) === pk));
  if (hit.length !== 1) return bad(); // لا تطابق، أو تطابق ملتبس بين أكثر من فرد: يراجع الموظف
  const m = hit[0];
  const evals = ok(await sb.from('evaluations').select('date,score').eq('member_id', m.id).order('date', { ascending: false }).limit(100));
  const cs = ok(await sb.from('courses').select('id,name,date').order('date', { ascending: false })), mine = new Set(ok(await sb.from('course_regs').select('course_id').eq('member_id', m.id)).map(r => r.course_id));
  audit(m.name + ' (عضو)', 'دخول بوابة الأعضاء', full ? '' : 'بالاسم فقط');
  const don = full && await portalDocsOn(), docs = don ? { status: await docStatus(m.id), token: jwt.sign({ m: m.id }, PS, { expiresIn: '30m' }) } : null;
  s.json({ rt: full ? jwt.sign({ m: m.id }, PS + ':req', { expiresIn: '30m' }) : null, limited: !full, name: m.name, phone: full ? (m.phone || '') : (digits(m.phone).length >= 4 ? '••••••' + digits(m.phone).slice(-3) : ''), addr: full ? (m.addr || '') : '', job: m.job || '', edu: m.education || '', unit: m.unit, docs, evals, courses: cs.map(x => ({ name: x.name, date: x.date || '', open: openC(x), applied: mine.has(x.id) })) });
}));
// مستمسكات البوابة: تعمل فقط حين يفعّلها المدير من الإعدادات، وتُفحص في كل طلب فتسري الإيقافات فوراً. رفع واستبدال فقط، ولا تُعرض الصور للعضو.
const pauth = async (q, s, n) => {
  try {
    const t = jwt.verify((q.headers.authorization || '').slice(7), PS);
    if (!(await portalDocsOn())) return fail(s, 403, 'قسم المستمسكات غير مفعّل حالياً');
    const { data: m } = await sb.from('members').select('id,name').eq('id', t.m).maybeSingle();
    if (!m) return fail(s, 401, 'انتهت الجلسة، أعد الدخول');
    q.pm = m; n();
  } catch (e) { fail(s, 401, 'انتهت الجلسة، أعد الدخول'); }
};
app.post('/api/portal/docs/:kind', pauth, j3m, A(async (q, s) => {
  s.set('Cache-Control', 'no-store');
  if (!Object.hasOwn(DOCS, q.params.kind)) return fail(s, 400, 'نوع غير صالح');
  const e = await docSave(q.pm.id, q.params.kind, (q.body || {}).img); if (e) return fail(s, 400, e);
  audit(q.pm.name + ' (عضو)', 'رفع مستمسك عبر البوابة', q.params.kind); s.json({ ok: 1, status: await docStatus(q.pm.id) });
}));

// ---- طلبات الأعضاء إلى الجهات والوزارات (نص توضيحي + حتى 3 صور). تقديمها من البوابة (بالاسم + الهاتف) أو من رابط العضو الخاص فقط
const TARGETS = ['وزارة الداخلية', 'وزارة الدفاع', 'وزارة الصحة', 'وزارة التربية', 'وزارة التعليم العالي والبحث العلمي', 'وزارة العمل والشؤون الاجتماعية', 'وزارة الإعمار والإسكان والبلديات والأشغال العامة', 'وزارة المالية', 'وزارة النفط', 'وزارة الكهرباء', 'وزارة النقل', 'وزارة الاتصالات', 'وزارة الزراعة', 'وزارة الموارد المائية', 'وزارة العدل', 'وزارة الخارجية', 'وزارة التجارة', 'وزارة الصناعة والمعادن', 'وزارة الثقافة والسياحة والآثار', 'وزارة الشباب والرياضة', 'وزارة التخطيط', 'مجلس الوزراء', 'هيئة الحشد الشعبي', 'أمانة بغداد', 'مجلس القضاء الأعلى', 'جهة أخرى'];
const RSTAT = ['جديد', 'قيد المعالجة', 'منجز', 'مرفوض'];
async function reqCreate(id, who, b) { // يعيد رسالة الخطأ أو null عند النجاح
  b = b || {};
  const target = String(b.target || '').trim(), other = String(b.other || '').trim().slice(0, 120), text = String(b.text || '').trim().slice(0, 2000);
  if (!TARGETS.includes(target)) return 'اختر الجهة أو الوزارة';
  const tg = target === 'جهة أخرى' ? (other ? 'جهة أخرى: ' + other : '') : target; if (!tg) return 'اكتب اسم الجهة';
  if (text.length < 5) return 'اكتب نصاً توضيحياً للطلب';
  const imgs = (Array.isArray(b.imgs) ? b.imgs : []).slice(0, 3), bufs = [];
  for (const img of imgs) {
    const x = /^data:image\/jpeg;base64,([A-Za-z0-9+/=]+)$/.exec(String(img || '')); if (!x) return 'صورة غير صالحة';
    const buf = Buffer.from(x[1], 'base64'); if (buf.length > 2.5e6) return 'الصورة كبيرة جداً';
    if (buf[0] !== 0xFF || buf[1] !== 0xD8) return 'صورة غير صالحة'; bufs.push(buf);
  }
  const { count } = await sb.from('member_requests').select('id', { count: 'exact', head: true }).eq('member_id', id).gte('created_at', new Date(Date.now() - 864e5).toISOString());
  if (count >= 5) return 'بلغت الحد الأقصى للطلبات اليوم (5). حاول غداً';
  const r = await sb.from('member_requests').insert({ member_id: id, target: tg, body: text, imgs: bufs.length }).select('id').single();
  if (r.error) return 'تعذر الحفظ';
  for (let i = 0; i < bufs.length; i++) {
    const u = await sb.storage.from(BUCKET).upload('requests/' + r.data.id + '/' + (i + 1) + '.jpg', bufs[i], { contentType: 'image/jpeg', upsert: true });
    if (u.error) { await sb.from('member_requests').delete().eq('id', r.data.id); return 'تعذر رفع الصور'; }
  }
  audit(who, 'تقديم طلب', tg); return null;
}
const reqMine = async id => ({ targets: TARGETS, items: ok(await sb.from('member_requests').select('id,target,body,imgs,status,note,created_at').eq('member_id', id).order('created_at', { ascending: false }).limit(50)).map(r => ({ id: r.id, target: r.target, text: r.body, imgs: r.imgs, status: r.status, note: r.note || '', at: r.created_at })) });
app.get('/api/m/requests', mauth, A(async (q, s) => s.json(await reqMine(q.l.member_id))));
app.post('/api/m/requests', mauth, j8m, A(async (q, s) => { const e = await reqCreate(q.l.member_id, q.mn, q.body); if (e) return fail(s, 400, e); s.json({ ok: 1 }); }));
const rqauth = async (q, s, n) => {
  try {
    const t = jwt.verify((q.headers.authorization || '').slice(7), PS + ':req');
    const { data: m } = await sb.from('members').select('id,name').eq('id', t.m).maybeSingle();
    if (!m) return fail(s, 401, 'انتهت الجلسة، أعد الدخول');
    q.pm = m; n();
  } catch (e) { fail(s, 401, 'انتهت الجلسة، أعد الدخول'); }
};
app.get('/api/portal/requests', rqauth, A(async (q, s) => { s.set('Cache-Control', 'no-store'); s.json(await reqMine(q.pm.id)); }));
app.post('/api/portal/requests', rqauth, j8m, A(async (q, s) => { s.set('Cache-Control', 'no-store'); const e = await reqCreate(q.pm.id, q.pm.name + ' (عضو)', q.body); if (e) return fail(s, 400, e); s.json({ ok: 1 }); }));

// ---- مدخل الأعضاء العام: بحث عن عضو (بالاسم + آخر 4 أرقام) أو تسجيل ذاتي بانتظار موافقة الموظف
const findFails = new Map(); // memberId -> { n, t }: قفل مؤقت بعد محاولات خاطئة، حماية من تخمين الأرقام
app.use('/api/m/find', rateLimit({ windowMs: 15 * 60e3, max: 15, skipSuccessfulRequests: true, message: { error: 'محاولات كثيرة، حاول لاحقاً' } }));
app.use('/api/m/signup', rateLimit({ windowMs: 60 * 60e3, max: 5, message: { error: 'طلبات كثيرة، حاول لاحقاً' } }));
app.post('/api/m/find', A(async (q, s) => {
  const nk = nameKey((q.body || {}).name), p = last4((q.body || {}).p), bad = () => fail(s, 401, 'لم نجد عضواً بهذه البيانات. اكتب الاسم الكامل كما في السجل وآخر 4 أرقام من هاتفك');
  if (nk.split(' ').length < 3 || nk.length > 120 || p.length !== 4) return bad();
  const c = (await all(() => sb.from('members').select('id,name,phone').order('id'))).filter(m => nameKey(m.name) === nk);
  if (c.length !== 1) return bad(); const m = c[0];
  const f = findFails.get(m.id) || { n: 0, t: Date.now() }; if (Date.now() - f.t > 36e5) { f.n = 0; f.t = Date.now(); }
  if (f.n >= 8) return fail(s, 423, 'تم إيقاف المحاولات مؤقتاً لهذا العضو. حاول بعد ساعة أو اطلب رابطاً خاصاً من الموظف');
  if (last4(m.phone).length < 4 || last4(m.phone) !== p) { f.n++; findFails.set(m.id, f); return bad(); }
  findFails.delete(m.id); audit(m.name + ' (عضو)', 'دخول عبر البحث', '');
  s.json({ token: jwt.sign({ m: m.id }, MS + ':s', { expiresIn: '2h' }) });
}));
app.post('/api/m/signup', A(async (q, s) => {
  const b = q.body || {}, name = String(b.name || '').trim().replace(/\s+/g, ' ').slice(0, 120), nk = nameKey(name);
  let ph = digits(b.phone); if (ph.length === 10 && ph[0] !== '0') ph = '0' + ph;
  if (nk.split(' ').length < 3) return fail(s, 400, 'اكتب الاسم الثلاثي على الأقل');
  if (ph.length < 10 || ph.length > 13) return fail(s, 400, 'رقم الهاتف غير صالح');
  const dup = 'تعذر التسجيل. إن كنت مسجلاً من قبل فاستخدم «بحث عن عضو»، وإلا فراجع مسؤول الإدارية';
  const ms = await all(() => sb.from('members').select('name,phone').order('id'));
  if (ms.some(m => nameKey(m.name) === nk || (digits(m.phone).slice(-10) && digits(m.phone).slice(-10) === ph.slice(-10)))) return fail(s, 409, dup);
  const { data: pend } = await sb.from('member_signups').select('id,name,phone').eq('status', 'جديد');
  if ((pend || []).some(x => nameKey(x.name) === nk || digits(x.phone).slice(-10) === ph.slice(-10))) return fail(s, 409, dup);
  const bd = /^\d{4}-\d{2}-\d{2}$/.test(String(b.birth || '')) && +String(b.birth).slice(0, 4) >= 1930 ? b.birth : null;
  const r = await sb.from('member_signups').insert({ name, phone: ph, addr: String(b.addr || '').slice(0, 200), job: String(b.job || '').slice(0, 80), education: String(b.edu || '').slice(0, 120), birth_date: bd });
  if (r.error) return fail(s, 400, 'تعذر الحفظ'); audit('زائر', 'طلب انتساب', name); s.json({ ok: 1 });
}));

// ---- إدارة طلبات الانتساب (للموظف بصلاحية add)
const SG = auth('add');
app.get('/api/signups', SG, A(async (q, s) => s.json(ok(await sb.from('member_signups').select('*').eq('status', 'جديد').order('created_at')).map(r => ({ id: r.id, name: r.name, phone: r.phone, addr: r.addr || '', job: r.job || '', edu: r.education || '', birth: r.birth_date || '', at: r.created_at })))));
app.post('/api/signups/:id/:act', SG, A(async (q, s) => {
  const { data: r } = await sb.from('member_signups').select('*').eq('id', q.params.id).eq('status', 'جديد').maybeSingle(); if (!r) return fail(s, 404, 'الطلب غير موجود أو عولج مسبقاً');
  q.ln = r.name;
  if (q.params.act === 'reject') { ok(await sb.from('member_signups').update({ status: 'مرفوض', handled_by: q.u.name }).eq('id', r.id)); return s.json({ ok: 1 }); }
  if (q.params.act !== 'approve') return fail(s, 400, 'إجراء غير صالح');
  const unit = String((q.body || {}).unit || ''); const { data: u } = await sb.from('units').select('name').eq('name', unit).maybeSingle();
  if (!u || !inScope(q.u, unit)) return fail(s, 400, 'اختر إدارية صالحة ضمن صلاحياتك');
  const m = await sb.from('members').insert(f2m({ name: r.name, type: (q.body || {}).type, unit, phone: r.phone, addr: r.addr, job: r.job, edu: r.education, birth: r.birth_date })).select('id').single();
  if (m.error) return fail(s, 400, 'تعذر إضافة العضو'); ok(await sb.from('member_signups').update({ status: 'مقبول', handled_by: q.u.name }).eq('id', r.id)); s.json({ ok: 1 });
}));

// ---- طلبات تعديل بيانات الأعضاء (للموظف بصلاحية edit ونطاق إدارياته): عرض القديم والجديد ثم قبول أو رفض
const ME = auth('edit');
app.get('/api/medits', ME, A(async (q, s) => s.json(ok(await sb.from('member_edits').select('id,changes,created_at,members(name,unit)').eq('status', 'جديد').order('created_at')).filter(r => r.members && inScope(q.u, r.members.unit)).map(r => ({ id: r.id, name: r.members.name, unit: r.members.unit, ch: r.changes, at: r.created_at })))));
app.post('/api/medits/:id/:act', ME, A(async (q, s) => {
  const { data: r } = await sb.from('member_edits').select('*, members(name,unit)').eq('id', q.params.id).eq('status', 'جديد').maybeSingle();
  if (!r || !r.members || !inScope(q.u, r.members.unit)) return fail(s, 404, 'الطلب غير موجود أو عولج مسبقاً');
  q.ln = r.members.name; const done = st => sb.from('member_edits').update({ status: st, handled_by: q.u.name, handled_at: new Date().toISOString() }).eq('id', r.id).eq('status', 'جديد');
  if (q.params.act === 'reject') { ok(await done('مرفوض')); return s.json({ ok: 1 }); }
  if (q.params.act !== 'approve') return fail(s, 400, 'إجراء غير صالح');
  const o = {}; for (const k of Object.keys(EF)) if (r.changes && r.changes[k]) o[k] = String(r.changes[k].to || '').trim();
  if ('name' in o && !o.name) return fail(s, 400, 'الاسم الجديد فارغ');
  if ('phone' in o && last4(o.phone).length < 4) return fail(s, 400, 'رقم الهاتف الجديد غير صالح');
  if (Object.keys(o).length) ok(await sb.from('members').update(o).eq('id', r.member_id));
  ok(await done('مقبول')); s.json({ ok: 1 });
}));

// ---- إدارة الطلبات (للموظف: صلاحية req ونطاق إدارياته)
const RQ = auth('req');
const reqRow = async (q, s) => { const { data: r } = await sb.from('member_requests').select('*, members(name,unit)').eq('id', q.params.id).maybeSingle(); if (!r || !r.members || !inScope(q.u, r.members.unit)) { fail(s, 403, 'غير مسموح'); return null; } q.ln = r.members.name; return r; };
app.get('/api/requests', RQ, A(async (q, s) => {
  const al = scope(q.u);
  const rows = ok(await sb.from('member_requests').select('*, members(name,unit,phone)').order('created_at', { ascending: false }).limit(300)).filter(r => r.members && (!al || al.includes(r.members.unit)));
  s.json(rows.map(r => ({ id: r.id, mid: r.member_id, name: r.members.name, unit: r.members.unit, phone: r.members.phone || '', target: r.target, text: r.body, imgs: r.imgs, status: r.status, note: r.note || '', by: r.handled_by || '', at: r.created_at })));
}));
app.get('/api/requests/:id/imgs', RQ, A(async (q, s) => {
  const r = await reqRow(q, s); if (!r) return;
  const paths = Array.from({ length: r.imgs }, (_, i) => 'requests/' + r.id + '/' + (i + 1) + '.jpg');
  const { data } = paths.length ? await sb.storage.from(BUCKET).createSignedUrls(paths, 600) : { data: [] };
  audit(q.u.name, 'عرض صور طلب', q.ln); s.json((data || []).map(x => x.signedUrl).filter(Boolean));
}));
app.put('/api/requests/:id', RQ, A(async (q, s) => {
  const r = await reqRow(q, s); if (!r) return;
  const st = RSTAT.includes((q.body || {}).status) ? q.body.status : r.status;
  ok(await sb.from('member_requests').update({ status: st, note: String((q.body || {}).note || '').slice(0, 500), handled_by: q.u.name, updated_at: new Date().toISOString() }).eq('id', r.id)); s.json({ ok: 1 });
}));
app.delete('/api/requests/:id', RQ, A(async (q, s) => {
  const r = await reqRow(q, s); if (!r) return;
  if (r.imgs) await sb.storage.from(BUCKET).remove(Array.from({ length: r.imgs }, (_, i) => 'requests/' + r.id + '/' + (i + 1) + '.jpg'));
  ok(await sb.from('member_requests').delete().eq('id', r.id)); s.json({ ok: 1 });
}));

// ---- الإداريات (للمدير فقط)
const adminOnly = (q, s, n) => q.u.is_admin ? n() : fail(s, 403, 'للمدير فقط');
app.get('/api/settings/portal', auth(), adminOnly, A(async (q, s) => s.json({ docs: await portalDocsOn() })));
app.put('/api/settings/portal', auth(), adminOnly, A(async (q, s) => {
  const on = (q.body || {}).docs === true;
  ok(await sb.from('app_settings').upsert({ key: 'portal_docs', value: on, updated_by: q.u.name, updated_at: new Date().toISOString() }, { onConflict: 'key' }));
  audit(q.u.name, on ? 'تفعيل المستمسكات في البوابة' : 'إيقاف المستمسكات في البوابة', ''); s.json({ docs: on });
}));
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
