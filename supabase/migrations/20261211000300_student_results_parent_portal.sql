-- Ensure the role helper exists on projects where schema.sql was not applied as a migration.
create or replace function public.current_user_role()
returns text
language sql
stable
security definer
set search_path = public
as $$
  select role from public.profiles where id = auth.uid()
$$;

-- Let students read only their own attendance and exam results.
-- Parents continue to read only records for children linked to their account.
drop policy if exists "attendance scoped read" on public.attendance;
create policy "attendance scoped read" on public.attendance
for select to authenticated
using (
  public.current_user_role() in ('admin','teacher')
  or exists (
    select 1 from public.parent_students ps
    where ps.student_id = attendance.student_id and ps.parent_id = auth.uid()
  )
  or exists (
    select 1 from public.students s
    where s.id = attendance.student_id and s.profile_id = auth.uid()
  )
);

drop policy if exists "results scoped read" on public.exam_results;
create policy "results scoped read" on public.exam_results
for select to authenticated
using (
  public.current_user_role() in ('admin','teacher')
  or exists (
    select 1 from public.parent_students ps
    where ps.student_id = exam_results.student_id and ps.parent_id = auth.uid()
  )
  or exists (
    select 1 from public.students s
    where s.id = exam_results.student_id and s.profile_id = auth.uid()
  )
);
