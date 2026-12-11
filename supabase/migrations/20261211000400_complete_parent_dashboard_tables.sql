-- Complete remaining base tables used by dashboards and parent/student views.
create table if not exists public.classes (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  grade text,
  section text,
  academic_year text,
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
create table if not exists public.homework (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  subject text,
  description text,
  due_date date,
  class_id uuid,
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

alter table public.classes enable row level security;
alter table public.teachers enable row level security;
alter table public.homework enable row level security;
alter table public.payments enable row level security;
grant select, insert, update, delete on public.classes, public.teachers, public.homework, public.payments to authenticated;

drop policy if exists "staff read classes" on public.classes;
create policy "staff read classes" on public.classes for select to authenticated
using (public.current_user_role() in ('admin','teacher','parent','student'));
drop policy if exists "admin manage classes" on public.classes;
create policy "admin manage classes" on public.classes for all to authenticated
using (public.current_user_role() = 'admin') with check (public.current_user_role() = 'admin');

drop policy if exists "teacher read directory" on public.teachers;
create policy "teacher read directory" on public.teachers for select to authenticated
using (public.current_user_role() in ('admin','teacher'));
drop policy if exists "admin manage teachers" on public.teachers;
create policy "admin manage teachers" on public.teachers for all to authenticated
using (public.current_user_role() = 'admin') with check (public.current_user_role() = 'admin');

drop policy if exists "homework visible to signed in" on public.homework;
create policy "homework visible to signed in" on public.homework for select to authenticated using (true);
drop policy if exists "admin manage homework" on public.homework;
create policy "admin manage homework" on public.homework for all to authenticated
using (public.current_user_role() = 'admin') with check (public.current_user_role() = 'admin');

drop policy if exists "payments scoped read" on public.payments;
create policy "payments scoped read" on public.payments for select to authenticated
using (
  public.current_user_role() = 'admin'
  or exists (
    select 1 from public.parent_students ps
    where ps.student_id = payments.student_id and ps.parent_id = auth.uid()
  )
);
drop policy if exists "admin manage payments" on public.payments;
create policy "admin manage payments" on public.payments for all to authenticated
using (public.current_user_role() = 'admin') with check (public.current_user_role() = 'admin');

-- This migration is safe to re-run because all table and policy operations are guarded.
