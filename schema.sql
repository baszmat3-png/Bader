-- شغّل هذا الملف كاملاً في Supabase > SQL Editor
create extension if not exists pgcrypto;

create table if not exists units (name text primary key);
insert into units values ('إدارية الكرخ'),('إدارية الرصافة'),('إدارية الكاظمية'),('إدارية الأعظمية') on conflict do nothing;

create table if not exists members (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  type text not null check (type in ('مجاهد','ابن مجاهد')),
  unit text not null references units(name) on update cascade,
  addr text default '',
  join_date date,
  father_join date,
  rate int default 3 check (rate between 1 and 5),
  note text default '',
  created_at timestamptz default now()
);

create table if not exists activities (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  date date not null,
  unit text not null default 'الكل',
  created_at timestamptz default now()
);

create table if not exists attendance (
  activity_id uuid references activities(id) on delete cascade,
  member_id uuid references members(id) on delete cascade,
  present boolean not null,
  primary key (activity_id, member_id)
);

create table if not exists app_users (
  id uuid primary key default gen_random_uuid(),
  username text unique not null,
  pass_hash text not null,
  name text not null,
  perms text[] default '{}',
  units text[] default '{}',
  is_admin boolean default false,
  created_at timestamptz default now()
);

-- أمان: تفعيل RLS بدون سياسات = لا وصول مباشر من المتصفح. الخادم فقط (service key) يصل للبيانات.
alter table units enable row level security;
alter table members enable row level security;
alter table activities enable row level security;
alter table attendance enable row level security;
alter table app_users enable row level security;

-- ====== الإصدار 2: حقول وجداول إضافية (آمن للتشغيل أكثر من مرة) ======
alter table members add column if not exists phone text default '';
alter table members add column if not exists role text default '';
alter table members add column if not exists status text default 'نشط';
alter table members add column if not exists father_id uuid references members(id) on delete set null;

create table if not exists evaluations (
  id uuid primary key default gen_random_uuid(),
  member_id uuid not null references members(id) on delete cascade,
  date date default current_date,
  score int not null check (score between 1 and 5),
  note text default '',
  by_name text default '',
  created_at timestamptz default now()
);
create table if not exists audit_log (
  id bigint generated always as identity primary key,
  at timestamptz default now(),
  user_name text,
  action text,
  detail text
);
alter table evaluations enable row level security;
alter table audit_log enable row level security;
create index if not exists idx_members_unit on members(unit);
create index if not exists idx_eval_member on evaluations(member_id);

-- ====== الإصدار 3: قسم الدورات (المعلمون والمواد واستمارات التقييم) — آمن للتشغيل أكثر من مرة ======
create table if not exists teachers (
  id uuid primary key default gen_random_uuid(),
  name text unique not null,
  created_at timestamptz default now()
);
create table if not exists subjects (
  id uuid primary key default gen_random_uuid(),
  teacher_id uuid not null references teachers(id) on delete cascade,
  name text not null,
  created_at timestamptz default now(),
  unique (teacher_id, name)
);
create table if not exists courses (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  date date,
  created_at timestamptz default now()
);
create table if not exists course_evals (
  id uuid primary key default gen_random_uuid(),
  course_id uuid not null references courses(id) on delete cascade,
  teacher_id uuid not null references teachers(id) on delete cascade,
  subject_id uuid not null references subjects(id) on delete cascade,
  member_id uuid not null references members(id) on delete cascade,
  ratings int[] not null default '{}',   -- 17 قيمة: 1=0-25% 2=26-50% 3=51-75% 4=76-100% (0 = بلا إجابة)
  learned text[] default '{}',
  suggest text[] default '{}',
  recommend text default '',
  why text default '',
  by_name text default '',
  created_at timestamptz default now(),
  unique (course_id, subject_id, member_id)
);
alter table teachers enable row level security;
alter table subjects enable row level security;
alter table courses enable row level security;
alter table course_evals enable row level security;
create index if not exists idx_subjects_teacher on subjects(teacher_id);
create index if not exists idx_ceval_member on course_evals(member_id);

-- ====== الإصدار 3 (تابع): حقول إضافية للأفراد ======
alter table members add column if not exists birth_date date;
alter table members add column if not exists job text default '';
alter table members add column if not exists education text default '';

-- ====== الإصدار 4: رابط العضو الخاص + التقديم على الدورات (آمن للتشغيل أكثر من مرة) ======
create table if not exists member_links (
  id uuid primary key default gen_random_uuid(),
  member_id uuid not null unique references members(id) on delete cascade, -- رابط واحد لكل عضو، والتجديد يستبدله
  token_hash text unique not null,                                         -- SHA-256 للرمز، والرمز نفسه لا يُحفظ
  expires_at timestamptz not null,
  fails int not null default 0,                                            -- محاولات التحقق الخاطئة، ويُقفل الرابط عند 5
  created_by text default '',
  created_at timestamptz default now()
);
create table if not exists course_regs (
  course_id uuid not null references courses(id) on delete cascade,
  member_id uuid not null references members(id) on delete cascade,
  created_at timestamptz default now(),
  primary key (course_id, member_id)
);
alter table member_links enable row level security;
alter table course_regs enable row level security;
-- زيادة عدّاد الأخطاء بشكل ذرّي (تمنع تخمين الأرقام بطلبات متوازية). تُستدعى من الخادم فقط.
create or replace function member_link_fail(lid uuid) returns int language sql as $$
  update member_links set fails = fails + 1 where id = lid returning fails;
$$;
revoke all on function member_link_fail(uuid) from public, anon, authenticated;
grant execute on function member_link_fail(uuid) to service_role;

-- ====== الإصدار 5: إعدادات النظام (تفعيل المستمسكات في بوابة الأعضاء) — آمن للتشغيل أكثر من مرة ======
create table if not exists app_settings (
  key text primary key,
  value jsonb,
  updated_by text default '',
  updated_at timestamptz default now()
);
alter table app_settings enable row level security;

-- ====== الإصدار 6: طلبات الأعضاء إلى الجهات والوزارات (نص + حتى 3 صور) — آمن للتشغيل أكثر من مرة ======
create table if not exists member_requests (
  id uuid primary key default gen_random_uuid(),
  member_id uuid not null references members(id) on delete cascade,
  target text not null,                    -- الجهة أو الوزارة الموجَّه إليها الطلب
  body text not null,                      -- النص التوضيحي
  imgs int not null default 0,             -- عدد الصور (0-3) في التخزين: requests/<id>/<n>.jpg
  status text not null default 'جديد' check (status in ('جديد','قيد المعالجة','منجز','مرفوض')),
  note text default '',                    -- ملاحظة الموظف (تظهر للعضو)
  handled_by text default '',
  created_at timestamptz default now(),
  updated_at timestamptz default now()
);
alter table member_requests enable row level security;
create index if not exists idx_req_member on member_requests(member_id, created_at desc);

-- ====== الإصدار 7: طلبات الانتساب (تسجيل ذاتي بانتظار موافقة الموظف) — آمن للتشغيل أكثر من مرة ======
create table if not exists member_signups (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  phone text not null,
  addr text default '',
  job text default '',
  education text default '',
  birth_date date,
  status text not null default 'جديد' check (status in ('جديد','مقبول','مرفوض')),
  handled_by text default '',
  created_at timestamptz default now()
);
alter table member_signups enable row level security;
create index if not exists idx_signups_status on member_signups(status, created_at desc);

-- ====== الإصدار 8: طلبات تعديل بيانات الأعضاء (يرسلها العضو وتُطبَّق بعد موافقة الموظف) — آمن للتشغيل أكثر من مرة ======
create table if not exists member_edits (
  id uuid primary key default gen_random_uuid(),
  member_id uuid not null references members(id) on delete cascade,
  changes jsonb not null,                 -- { الحقل: { from: القديم, to: الجديد } }
  status text not null default 'جديد' check (status in ('جديد','مقبول','مرفوض')),
  handled_by text default '',
  handled_at timestamptz,
  created_at timestamptz default now()
);
alter table member_edits enable row level security;
create index if not exists idx_member_edits_status on member_edits(status, created_at desc);
create index if not exists idx_member_edits_member on member_edits(member_id, created_at desc);
