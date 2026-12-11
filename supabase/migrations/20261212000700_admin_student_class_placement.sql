-- Allow administrators to place registered students into a class from the admin portal.
grant select, update on public.students to authenticated;
drop policy if exists "admin update student class placement" on public.students;
create policy "admin update student class placement"
on public.students for update to authenticated
using (public.current_user_role() = 'admin')
with check (public.current_user_role() = 'admin');

notify pgrst, 'reload schema';
