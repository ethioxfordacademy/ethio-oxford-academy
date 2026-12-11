-- Ethio-Oxford: ID-based student and parent accounts
-- Run once in Supabase SQL Editor. Existing admin/teacher/parent accounts remain intact.
alter table public.profiles add column if not exists login_id text;
alter table public.profiles add column if not exists auth_email text;
create unique index if not exists profiles_login_id_unique on public.profiles(login_id) where login_id is not null;

alter table public.profiles drop constraint if exists profiles_role_check;
alter table public.profiles add constraint profiles_role_check
  check (role in ('admin','teacher','parent','student'));

alter table public.students add column if not exists profile_id uuid unique
  references public.profiles(id) on delete set null;

drop policy if exists "student read own record" on public.students;
create policy "student read own record" on public.students for select to authenticated
using (profile_id = auth.uid());

-- Parent IDs are stored in profiles.login_id; the existing parent_students table
-- links each parent profile to the students they are allowed to view.
