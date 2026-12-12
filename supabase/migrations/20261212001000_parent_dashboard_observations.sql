-- Parent dashboard support: staff observations and parent access to published class resources.
create table if not exists public.student_observations (
 id uuid primary key default gen_random_uuid(),
 student_id uuid not null references public.students(id) on delete cascade,
 observed_at date not null default current_date,
 category text not null default 'General',
 note text not null,
 created_by uuid references public.profiles(id) on delete set null,
 created_at timestamptz not null default now()
);
alter table public.student_observations enable row level security;
grant select, insert, update on public.student_observations to authenticated;
drop policy if exists "parents and staff read student observations" on public.student_observations;
create policy "parents and staff read student observations"
on public.student_observations for select to authenticated
using (
 public.current_user_role() = 'admin'
 or exists (
  select 1 from public.parent_students ps
  where ps.student_id = student_observations.student_id and ps.parent_id = auth.uid()
 )
 or (public.current_user_role() = 'teacher' and exists (
  select 1 from public.students s
  where s.id = student_observations.student_id
    and public.teacher_is_assigned_to_class(s.class_id)
 ))
);
drop policy if exists "staff manage student observations" on public.student_observations;
create policy "staff manage student observations"
on public.student_observations for all to authenticated
using (
 public.current_user_role() = 'admin'
 or (public.current_user_role() = 'teacher' and exists (
  select 1 from public.students s
  where s.id = student_observations.student_id
    and public.teacher_is_assigned_to_class(s.class_id)
 ))
)
with check (
 public.current_user_role() = 'admin'
 or (public.current_user_role() = 'teacher' and exists (
  select 1 from public.students s
  where s.id = student_observations.student_id
    and public.teacher_is_assigned_to_class(s.class_id)
 ))
);

-- Parents may read published learning resources assigned to their linked children's classes.
drop policy if exists "read published learning resources" on public.learning_resources;
create policy "read published learning resources"
on public.learning_resources for select to authenticated
using (
 is_published and (
  public.current_user_role() in ('admin','teacher')
  or exists (select 1 from public.students s
    where s.profile_id = auth.uid() and s.class_id = learning_resources.class_id)
  or exists (select 1 from public.parent_students ps
    join public.students s on s.id = ps.student_id
    where ps.parent_id = auth.uid() and s.class_id = learning_resources.class_id)
 )
);
notify pgrst, 'reload schema';

-- Parents may see contact details for teachers assigned to their linked children's classes.
drop policy if exists "parents read linked teachers" on public.teachers;
create policy "parents read linked teachers" on public.teachers
for select to authenticated
using (
 public.current_user_role() = 'admin'
 or exists (
  select 1
  from public.teacher_assignments ta
  join public.parent_students ps on ps.parent_id = auth.uid()
  join public.students s on s.id = ps.student_id and s.class_id = ta.class_id
  where ta.teacher_id = teachers.id
 )
);
