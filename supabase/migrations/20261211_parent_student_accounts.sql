-- Account support for Parent and Student ID/password login.
-- Run after the existing supabase/schema.sql.
alter table public.profiles drop constraint if exists profiles_role_check;
alter table public.profiles add constraint profiles_role_check
  check (role in ('admin','teacher','parent','student'));

create table if not exists public.academy_login_accounts (
  user_id uuid primary key references auth.users(id) on delete cascade,
  login_id text not null unique,
  account_type text not null check (account_type in ('parent','student')),
  auth_email text not null unique,
  created_at timestamptz not null default now()
);
alter table public.academy_login_accounts enable row level security;
revoke all on public.academy_login_accounts from anon, authenticated;
grant usage on schema public to service_role;
grant all on public.academy_login_accounts to service_role;

-- Ensure profile role reads work for Student accounts too.
