-- Reconcile both historical definitions of academy_login_accounts.
-- Some installs created the table without user_id; others already have it.
alter table public.academy_login_accounts add column if not exists user_id uuid;

update public.academy_login_accounts a
set user_id = p.id
from public.profiles p
where a.user_id is null and p.login_id = a.login_id;

update public.academy_login_accounts a
set user_id = u.id
from auth.users u
where a.user_id is null and lower(u.email) = lower(a.auth_email);

do $$
begin
  if not exists (
    select 1 from pg_constraint
    where conname = 'academy_login_accounts_user_id_fkey'
      and conrelid = 'public.academy_login_accounts'::regclass
  ) then
    alter table public.academy_login_accounts
      add constraint academy_login_accounts_user_id_fkey
      foreign key (user_id) references auth.users(id) on delete cascade;
  end if;
end $$;

create unique index if not exists academy_login_accounts_user_id_unique
  on public.academy_login_accounts(user_id) where user_id is not null;

alter table public.academy_login_accounts enable row level security;
revoke all on public.academy_login_accounts from anon, authenticated;
grant usage on schema public to service_role;
grant select, insert, update, delete on public.academy_login_accounts to service_role;
