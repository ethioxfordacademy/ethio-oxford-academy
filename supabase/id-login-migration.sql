-- Ethio-Oxford: secure ID/password login for Students and Parents.
-- Run once in Supabase SQL Editor, then deploy both Edge Functions.
alter table public.profiles add column if not exists login_id text;
alter table public.profiles add column if not exists auth_email text;
alter table public.profiles drop constraint if exists profiles_role_check;
alter table public.profiles add constraint profiles_role_check check (role in ('admin','teacher','parent','student'));
create unique index if not exists profiles_login_id_unique on public.profiles(login_id) where login_id is not null;
alter table public.students add column if not exists profile_id uuid unique references public.profiles(id) on delete set null;
create table if not exists public.academy_login_accounts (
  login_id text primary key,
  account_type text not null check (account_type in ('student','parent')),
  auth_email text not null unique,
  created_at timestamptz not null default now()
);
alter table public.academy_login_accounts enable row level security;
revoke all on public.academy_login_accounts from anon, authenticated;
grant select, insert, delete on public.academy_login_accounts to service_role;
drop policy if exists "student read own record" on public.students;
create policy "student read own record" on public.students for select to authenticated using (profile_id = auth.uid());
