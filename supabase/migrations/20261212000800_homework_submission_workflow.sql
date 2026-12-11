-- Student homework submissions and teacher class-scoped review.
alter table public.homework_submissions enable row level security;
grant select, insert, update on public.homework_submissions to authenticated;

drop policy if exists "student read own submissions" on public.homework_submissions;
create policy "student read own submissions" on public.homework_submissions
for select to authenticated
using (
  public.current_user_role()='admin'
  or exists(select 1 from public.students s where s.id=homework_submissions.student_id and s.profile_id=auth.uid())
  or exists(select 1 from public.parent_students ps where ps.student_id=homework_submissions.student_id and ps.parent_id=auth.uid())
  or exists(
    select 1 from public.homework h join public.students s on s.id=homework_submissions.student_id
    where h.id=homework_submissions.homework_id
      and public.current_user_role()='teacher'
      and public.teacher_is_assigned_to_class(h.class_id)
  )
);

drop policy if exists "student submit own homework" on public.homework_submissions;
create policy "student submit own homework" on public.homework_submissions
for insert to authenticated
with check (
  exists(select 1 from public.students s where s.id=homework_submissions.student_id and s.profile_id=auth.uid())
  and exists(select 1 from public.homework h where h.id=homework_submissions.homework_id and h.is_published=true)
);

drop policy if exists "admin teacher grade submissions" on public.homework_submissions;
drop policy if exists "teacher grade assigned submissions" on public.homework_submissions;
create policy "teacher grade assigned submissions" on public.homework_submissions
for update to authenticated
using (
  public.current_user_role()='admin'
  or exists(
    select 1 from public.homework h
    join public.students s on s.id=homework_submissions.student_id
    where h.id=homework_submissions.homework_id
      and h.class_id=s.class_id
      and public.teacher_is_assigned_to_class(h.class_id)
  )
)
with check (
  public.current_user_role()='admin'
  or exists(
    select 1 from public.homework h
    join public.students s on s.id=homework_submissions.student_id
    where h.id=homework_submissions.homework_id
      and h.class_id=s.class_id
      and public.teacher_is_assigned_to_class(h.class_id)
  )
);

notify pgrst, 'reload schema';
