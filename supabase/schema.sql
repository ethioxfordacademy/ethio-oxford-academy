-- Ethio-Oxford Academy initial database schema
-- Run this in Supabase Dashboard > SQL Editor using the project owner account.
-- Do not put a service_role key in website code.

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null,
  role text not null check (role in ('admin','teacher','parent','student')),
  created_at timestamptz not null default now()
);
create table if not exists public.classes (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  grade text,
  section text,
  academic_year text,
  created_at timestamptz not null default now()
);
create table if not exists public.students (
  id uuid primary key default gen_random_uuid(),
  student_code text unique,
  full_name text not null,
  grade text,
  section text,
  class_id uuid references public.classes(id) on delete set null,
  status text not null default 'active',
  created_at timestamptz not null default now()
);
create table if not exists public.teachers (
  id uuid primary key default gen_random_uuid(),
  profile_id uuid unique references public.profiles(id) on delete set null,
  full_name text not null,
  email text,
  phone text,
  subject text,
  created_at timestamptz not null default now()
);
create table if not exists public.parent_students (
  parent_id uuid not null references public.profiles(id) on delete cascade,
  student_id uuid not null references public.students(id) on delete cascade,
  primary key(parent_id, student_id)
);
create table if not exists public.attendance (
  id uuid primary key default gen_random_uuid(),
  student_id uuid not null references public.students(id) on delete cascade,
  attendance_date date not null default current_date,
  status text not null check(status in ('present','absent','late','excused')),
  note text,
  created_at timestamptz not null default now(),
  unique(student_id, attendance_date)
);
create table if not exists public.exams (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  subject text not null,
  exam_date date,
  total_marks numeric(7,2) not null default 100,
  class_id uuid references public.classes(id) on delete set null,
  created_at timestamptz not null default now()
);
create table if not exists public.exam_results (
  id uuid primary key default gen_random_uuid(),
  exam_id uuid not null references public.exams(id) on delete cascade,
  student_id uuid not null references public.students(id) on delete cascade,
  marks numeric(7,2) not null check(marks >= 0),
  remark text,
  unique(exam_id, student_id)
);
create table if not exists public.homework (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  subject text,
  description text,
  due_date date,
  class_id uuid references public.classes(id) on delete set null,
  created_at timestamptz not null default now()
);
create table if not exists public.payments (
  id uuid primary key default gen_random_uuid(),
  student_id uuid not null references public.students(id) on delete cascade,
  amount numeric(12,2) not null check(amount >= 0),
  currency text not null default 'ETB',
  status text not null default 'pending' check(status in ('pending','paid','overdue','waived')),
  paid_at timestamptz,
  note text,
  created_at timestamptz not null default now()
);

create or replace function public.current_user_role()
returns text language sql stable security definer set search_path = public
as $$ select role from public.profiles where id = auth.uid() $$;

alter table public.profiles enable row level security;
alter table public.classes enable row level security;
alter table public.students enable row level security;
alter table public.teachers enable row level security;
alter table public.parent_students enable row level security;
alter table public.attendance enable row level security;
alter table public.exams enable row level security;
alter table public.exam_results enable row level security;
alter table public.homework enable row level security;
alter table public.payments enable row level security;

-- Profiles: users can read their own profile; admins manage school profiles.
drop policy if exists "profile read own or admin" on public.profiles;
create policy "profile read own or admin" on public.profiles for select to authenticated
using (id = auth.uid() or public.current_user_role() = 'admin');
drop policy if exists "admin manage profiles" on public.profiles;
create policy "admin manage profiles" on public.profiles for all to authenticated
using (public.current_user_role() = 'admin') with check (public.current_user_role() = 'admin');

-- Core school data: admins and teachers read; parents only see linked children and relevant records.
drop policy if exists "staff read classes" on public.classes;
create policy "staff read classes" on public.classes for select to authenticated
using (public.current_user_role() in ('admin','teacher','parent'));
drop policy if exists "admin manage classes" on public.classes;
create policy "admin manage classes" on public.classes for all to authenticated
using (public.current_user_role() = 'admin') with check (public.current_user_role() = 'admin');

drop policy if exists "students scoped read" on public.students;
create policy "students scoped read" on public.students for select to authenticated
using (public.current_user_role() in ('admin','teacher') or exists(select 1 from public.parent_students ps where ps.student_id = students.id and ps.parent_id = auth.uid()));
drop policy if exists "admin manage students" on public.students;
create policy "admin manage students" on public.students for all to authenticated
using (public.current_user_role() = 'admin') with check (public.current_user_role() = 'admin');

drop policy if exists "teacher read directory" on public.teachers;
create policy "teacher read directory" on public.teachers for select to authenticated
using (public.current_user_role() in ('admin','teacher'));
drop policy if exists "admin manage teachers" on public.teachers;
create policy "admin manage teachers" on public.teachers for all to authenticated
using (public.current_user_role() = 'admin') with check (public.current_user_role() = 'admin');

drop policy if exists "parent links scoped" on public.parent_students;
create policy "parent links scoped" on public.parent_students for select to authenticated
using (parent_id = auth.uid() or public.current_user_role() = 'admin');
drop policy if exists "admin manage parent links" on public.parent_students;
create policy "admin manage parent links" on public.parent_students for all to authenticated
using (public.current_user_role() = 'admin') with check (public.current_user_role() = 'admin');

drop policy if exists "attendance scoped read" on public.attendance;
create policy "attendance scoped read" on public.attendance for select to authenticated
using (public.current_user_role() in ('admin','teacher') or exists(select 1 from public.parent_students ps where ps.student_id = attendance.student_id and ps.parent_id = auth.uid()));
drop policy if exists "admin manage attendance" on public.attendance;
create policy "admin manage attendance" on public.attendance for all to authenticated
using (public.current_user_role() = 'admin') with check (public.current_user_role() = 'admin');

drop policy if exists "exams visible to signed in" on public.exams;
create policy "exams visible to signed in" on public.exams for select to authenticated using (true);
drop policy if exists "admin manage exams" on public.exams;
create policy "admin manage exams" on public.exams for all to authenticated
using (public.current_user_role() = 'admin') with check (public.current_user_role() = 'admin');

drop policy if exists "results scoped read" on public.exam_results;
create policy "results scoped read" on public.exam_results for select to authenticated
using (public.current_user_role() in ('admin','teacher') or exists(select 1 from public.parent_students ps where ps.student_id = exam_results.student_id and ps.parent_id = auth.uid()));
drop policy if exists "admin manage results" on public.exam_results;
create policy "admin manage results" on public.exam_results for all to authenticated
using (public.current_user_role() = 'admin') with check (public.current_user_role() = 'admin');

drop policy if exists "homework visible to signed in" on public.homework;
create policy "homework visible to signed in" on public.homework for select to authenticated using (true);
drop policy if exists "admin manage homework" on public.homework;
create policy "admin manage homework" on public.homework for all to authenticated
using (public.current_user_role() = 'admin') with check (public.current_user_role() = 'admin');

drop policy if exists "payments scoped read" on public.payments;
create policy "payments scoped read" on public.payments for select to authenticated
using (public.current_user_role() = 'admin' or exists(select 1 from public.parent_students ps where ps.student_id = payments.student_id and ps.parent_id = auth.uid()));
drop policy if exists "admin manage payments" on public.payments;
create policy "admin manage payments" on public.payments for all to authenticated
using (public.current_user_role() = 'admin') with check (public.current_user_role() = 'admin');

-- Create each login under Authentication > Users, then add its matching profile row.
-- Example (replace UUID and name with real values):
-- insert into public.profiles(id, full_name, role) values ('AUTH-USER-UUID','School Administrator','admin');
-- Add parent-child relationships to parent_students only after creating both records.


-- API privileges for signed-in academy users.
-- Row Level Security policies above still control which records each role can access.
grant select, insert, update, delete on all tables in schema public to authenticated;
grant usage, select on all sequences in schema public to authenticated;
grant execute on all functions in schema public to authenticated;
