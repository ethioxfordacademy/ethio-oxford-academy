-- Teacher publishing and class-scoped access for Ethio-Oxford Academy.
-- Teachers can only manage records for classes assigned to their teacher profile.
create or replace function public.teacher_is_assigned_to_class(target_class uuid)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.teacher_assignments ta
    join public.teachers t on t.id = ta.teacher_id
    where t.profile_id = auth.uid()
      and ta.class_id = target_class
  );
$$;
grant execute on function public.teacher_is_assigned_to_class(uuid) to authenticated;

alter table public.learning_resources
  add column if not exists class_id uuid references public.classes(id) on delete set null;
alter table public.homework
  add column if not exists is_published boolean not null default false;
alter table public.exams
  add column if not exists is_published boolean not null default false;

-- Teachers only see their own assignment rows.
drop policy if exists "read teacher assignments" on public.teacher_assignments;
drop policy if exists "teacher read own assignments" on public.teacher_assignments;
create policy "teacher read own assignments" on public.teacher_assignments
for select to authenticated
using (
  public.current_user_role() = 'admin'
  or exists (
    select 1 from public.teachers t
    where t.id = teacher_assignments.teacher_id and t.profile_id = auth.uid()
  )
  or exists (
    select 1 from public.students s
    where s.profile_id = auth.uid() and s.class_id = teacher_assignments.class_id
  )
  or exists (
    select 1 from public.parent_students ps
    join public.students s on s.id = ps.student_id
    where ps.parent_id = auth.uid() and s.class_id = teacher_assignments.class_id
  )
);

-- Students are visible to admins and teachers assigned to the student's class.
drop policy if exists "student read own student row" on public.students;
drop policy if exists "students scoped read" on public.students;
create policy "students scoped read" on public.students
for select to authenticated
using (
  profile_id = auth.uid()
  or public.current_user_role() = 'admin'
  or (public.current_user_role() = 'teacher' and public.teacher_is_assigned_to_class(class_id))
  or exists (
    select 1 from public.parent_students ps
    where ps.student_id = students.id and ps.parent_id = auth.uid()
  )
);

-- Learning materials: teacher can create for assigned classes; learners/parents see published items for their class.
drop policy if exists "read published learning resources" on public.learning_resources;
drop policy if exists "admin manage learning resources" on public.learning_resources;
drop policy if exists "teacher manage assigned learning resources" on public.learning_resources;
create policy "read published learning resources" on public.learning_resources
for select to authenticated
using (
  public.current_user_role() = 'admin'
  or (public.current_user_role() = 'teacher' and public.teacher_is_assigned_to_class(class_id))
  or (
    is_published and exists (
      select 1 from public.students s
      where s.class_id = learning_resources.class_id
        and (s.profile_id = auth.uid() or exists (
          select 1 from public.parent_students ps
          where ps.student_id = s.id and ps.parent_id = auth.uid()
        ))
    )
  )
);
create policy "teacher manage assigned learning resources" on public.learning_resources
for all to authenticated
using (
  public.current_user_role() = 'admin'
  or (public.current_user_role() = 'teacher' and public.teacher_is_assigned_to_class(class_id))
)
with check (
  public.current_user_role() = 'admin'
  or (public.current_user_role() = 'teacher' and public.teacher_is_assigned_to_class(class_id))
);

-- Homework: teacher manages assigned class; student/parent sees published class homework only.
drop policy if exists "homework visible to signed in" on public.homework;
drop policy if exists "student read class homework" on public.homework;
drop policy if exists "admin manage homework" on public.homework;
drop policy if exists "teacher manage assigned homework" on public.homework;
create policy "homework visible to signed in" on public.homework
for select to authenticated
using (
  public.current_user_role() = 'admin'
  or (public.current_user_role() = 'teacher' and public.teacher_is_assigned_to_class(class_id))
  or (
    is_published and exists (
      select 1 from public.students s
      where s.class_id = homework.class_id
        and (s.profile_id = auth.uid() or exists (
          select 1 from public.parent_students ps
          where ps.student_id = s.id and ps.parent_id = auth.uid()
        ))
    )
  )
);
create policy "teacher manage assigned homework" on public.homework
for all to authenticated
using (
  public.current_user_role() = 'admin'
  or (public.current_user_role() = 'teacher' and public.teacher_is_assigned_to_class(class_id))
)
with check (
  public.current_user_role() = 'admin'
  or (public.current_user_role() = 'teacher' and public.teacher_is_assigned_to_class(class_id))
);

-- Exams are published by assigned teachers; results remain scoped to the learner/parent.
drop policy if exists "exams visible to signed in" on public.exams;
drop policy if exists "admin manage exams" on public.exams;
drop policy if exists "teacher manage assigned exams" on public.exams;
create policy "exams visible to signed in" on public.exams
for select to authenticated
using (
  public.current_user_role() = 'admin'
  or (public.current_user_role() = 'teacher' and public.teacher_is_assigned_to_class(class_id))
  or (
    is_published and exists (
      select 1 from public.students s
      where s.class_id = exams.class_id
        and (s.profile_id = auth.uid() or exists (
          select 1 from public.parent_students ps
          where ps.student_id = s.id and ps.parent_id = auth.uid()
        ))
    )
  )
);
create policy "teacher manage assigned exams" on public.exams
for all to authenticated
using (
  public.current_user_role() = 'admin'
  or (public.current_user_role() = 'teacher' and public.teacher_is_assigned_to_class(class_id))
)
with check (
  public.current_user_role() = 'admin'
  or (public.current_user_role() = 'teacher' and public.teacher_is_assigned_to_class(class_id))
);

drop policy if exists "attendance scoped read" on public.attendance;
drop policy if exists "admin manage attendance" on public.attendance;
drop policy if exists "teacher manage assigned attendance" on public.attendance;
create policy "attendance scoped read" on public.attendance
for select to authenticated
using (
  public.current_user_role() = 'admin'
  or exists (
    select 1 from public.students s
    where s.id = attendance.student_id and (
      s.profile_id = auth.uid()
      or (public.current_user_role() = 'teacher' and public.teacher_is_assigned_to_class(s.class_id))
      or exists (select 1 from public.parent_students ps where ps.student_id=s.id and ps.parent_id=auth.uid())
    )
  )
);
create policy "teacher manage assigned attendance" on public.attendance
for all to authenticated
using (
  public.current_user_role() = 'admin'
  or (public.current_user_role() = 'teacher' and exists (
    select 1 from public.students s
    where s.id = attendance.student_id and public.teacher_is_assigned_to_class(s.class_id)
  ))
)
with check (
  public.current_user_role() = 'admin'
  or (public.current_user_role() = 'teacher' and exists (
    select 1 from public.students s
    where s.id = attendance.student_id and public.teacher_is_assigned_to_class(s.class_id)
  ))
);

drop policy if exists "results scoped read" on public.exam_results;
drop policy if exists "admin manage results" on public.exam_results;
drop policy if exists "admin teacher manage results" on public.exam_results;
drop policy if exists "teacher manage assigned results" on public.exam_results;
create policy "results scoped read" on public.exam_results
for select to authenticated
using (
  public.current_user_role() = 'admin'
  or exists (
    select 1 from public.students s
    where s.id = exam_results.student_id and (
      s.profile_id = auth.uid()
      or exists (select 1 from public.parent_students ps where ps.student_id=s.id and ps.parent_id=auth.uid())
      or (public.current_user_role() = 'teacher' and public.teacher_is_assigned_to_class(s.class_id))
    )
  )
);
create policy "teacher manage assigned results" on public.exam_results
for all to authenticated
using (
  public.current_user_role() = 'admin'
  or (public.current_user_role() = 'teacher' and exists (
    select 1 from public.exams e
    join public.students s on s.id = exam_results.student_id
    where e.id = exam_results.exam_id
      and e.class_id = s.class_id
      and public.teacher_is_assigned_to_class(e.class_id)
  ))
)
with check (
  public.current_user_role() = 'admin'
  or (public.current_user_role() = 'teacher' and exists (
    select 1 from public.exams e
    join public.students s on s.id = exam_results.student_id
    where e.id = exam_results.exam_id
      and e.class_id = s.class_id
      and public.teacher_is_assigned_to_class(e.class_id)
  ))
);

notify pgrst, 'reload schema';
