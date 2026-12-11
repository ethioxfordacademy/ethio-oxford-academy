-- Student portal data model and role-scoped access.
-- Applied by the repository's Supabase db push workflow.
alter table public.students add column if not exists class_id uuid references public.classes(id) on delete set null;
alter table public.students add column if not exists profile_picture_url text;
alter table public.students add column if not exists academic_year text;
alter table public.students add column if not exists parent_name text;
alter table public.students add column if not exists parent_phone text;

create table if not exists public.subjects (
 id uuid primary key default gen_random_uuid(),
 name text not null unique,
 grade text,
 is_active boolean not null default true,
 created_at timestamptz not null default now()
);
create table if not exists public.teacher_assignments (
 id uuid primary key default gen_random_uuid(),
 teacher_id uuid not null references public.teachers(id) on delete cascade,
 class_id uuid references public.classes(id) on delete cascade,
 subject_id uuid references public.subjects(id) on delete cascade,
 created_at timestamptz not null default now(),
 unique(teacher_id,class_id,subject_id)
);
create table if not exists public.learning_resources (
 id uuid primary key default gen_random_uuid(),
 title text not null,
 subject_id uuid references public.subjects(id) on delete set null,
 grade text,
 resource_type text not null check(resource_type in ('note','pdf','video','lesson','link')),
 url text,
 description text,
 is_published boolean not null default false,
 created_at timestamptz not null default now()
);
create table if not exists public.homework_submissions (
 id uuid primary key default gen_random_uuid(),
 homework_id uuid not null references public.homework(id) on delete cascade,
 student_id uuid not null references public.students(id) on delete cascade,
 submission_text text,
 file_url text,
 submitted_at timestamptz not null default now(),
 score numeric(7,2),
 feedback text,
 status text not null default 'submitted',
 unique(homework_id,student_id)
);
create table if not exists public.messages (
 id uuid primary key default gen_random_uuid(),
 sender_id uuid references public.profiles(id) on delete set null,
 recipient_id uuid not null references public.profiles(id) on delete cascade,
 subject text,
 body text not null,
 created_at timestamptz not null default now(),
 read_at timestamptz
);
create table if not exists public.notifications (
 id uuid primary key default gen_random_uuid(),
 recipient_id uuid not null references public.profiles(id) on delete cascade,
 title text not null,
 body text,
 created_at timestamptz not null default now(),
 read_at timestamptz
);
create table if not exists public.timetable_entries (
 id uuid primary key default gen_random_uuid(),
 class_id uuid references public.classes(id) on delete cascade,
 subject_id uuid references public.subjects(id) on delete set null,
 teacher_id uuid references public.teachers(id) on delete set null,
 day_of_week smallint not null check(day_of_week between 1 and 7),
 starts_at time not null,
 ends_at time not null,
 room text,
 entry_type text not null default 'lesson'
);
create table if not exists public.school_events (
 id uuid primary key default gen_random_uuid(),
 title text not null,
 description text,
 event_date date not null,
 event_type text default 'school',
 created_at timestamptz not null default now()
);
create table if not exists public.quizzes (
 id uuid primary key default gen_random_uuid(),
 title text not null,
 subject_id uuid references public.subjects(id) on delete set null,
 grade text,
 is_published boolean not null default false,
 created_at timestamptz not null default now()
);
create table if not exists public.quiz_questions (
 id uuid primary key default gen_random_uuid(),
 quiz_id uuid not null references public.quizzes(id) on delete cascade,
 question text not null,
 options jsonb not null default '[]'::jsonb,
 correct_answer text,
 points numeric(7,2) not null default 1
);
create table if not exists public.quiz_attempts (
 id uuid primary key default gen_random_uuid(),
 quiz_id uuid not null references public.quizzes(id) on delete cascade,
 student_id uuid not null references public.students(id) on delete cascade,
 answers jsonb not null default '{}'::jsonb,
 score numeric(7,2),
 submitted_at timestamptz not null default now()
);
create table if not exists public.student_achievements (
 id uuid primary key default gen_random_uuid(),
 student_id uuid not null references public.students(id) on delete cascade,
 title text not null,
 description text,
 achieved_on date not null default current_date
);
create table if not exists public.certificates (
 id uuid primary key default gen_random_uuid(),
 student_id uuid not null references public.students(id) on delete cascade,
 title text not null,
 issued_on date not null default current_date,
 file_url text
);

create or replace function public.can_access_student_record(target_student uuid)
returns boolean language sql stable security definer set search_path=public
as $$
 select exists(select 1 from public.students s where s.id=target_student and s.profile_id=auth.uid())
 or exists(select 1 from public.parent_students ps where ps.student_id=target_student and ps.parent_id=auth.uid())
 or public.current_user_role() in ('admin','teacher')
$$;
grant execute on function public.can_access_student_record(uuid) to authenticated;

alter table public.subjects enable row level security;
alter table public.teacher_assignments enable row level security;
alter table public.learning_resources enable row level security;
alter table public.homework_submissions enable row level security;
alter table public.messages enable row level security;
alter table public.notifications enable row level security;
alter table public.timetable_entries enable row level security;
alter table public.school_events enable row level security;
alter table public.quizzes enable row level security;
alter table public.quiz_questions enable row level security;
alter table public.quiz_attempts enable row level security;
alter table public.student_achievements enable row level security;
alter table public.certificates enable row level security;

grant select,insert,update,delete on public.subjects,public.teacher_assignments,public.learning_resources,
 public.homework_submissions,public.messages,public.notifications,public.timetable_entries,
 public.school_events,public.quizzes,public.quiz_questions,public.quiz_attempts,
 public.student_achievements,public.certificates to authenticated;

drop policy if exists "student read own student row" on public.students;
create policy "student read own student row" on public.students for select to authenticated
using(profile_id=auth.uid() or public.current_user_role() in ('admin','teacher') or exists(
 select 1 from public.parent_students ps where ps.student_id=students.id and ps.parent_id=auth.uid()));

drop policy if exists "student own payments" on public.payments;
create policy "student own payments" on public.payments for select to authenticated
using(public.can_access_student_record(student_id));

drop policy if exists "student read class homework" on public.homework;
create policy "student read class homework" on public.homework for select to authenticated
using(public.current_user_role() in ('admin','teacher') or exists(
 select 1 from public.students s where s.profile_id=auth.uid() and s.class_id=homework.class_id)
 or exists(select 1 from public.parent_students ps join public.students s on s.id=ps.student_id
 where ps.parent_id=auth.uid() and s.class_id=homework.class_id));

drop policy if exists "student read subjects" on public.subjects;
create policy "student read subjects" on public.subjects for select to authenticated using(is_active);
drop policy if exists "admin manage subjects" on public.subjects;
create policy "admin manage subjects" on public.subjects for all to authenticated
using(public.current_user_role()='admin') with check(public.current_user_role()='admin');

drop policy if exists "read teacher assignments" on public.teacher_assignments;
create policy "read teacher assignments" on public.teacher_assignments for select to authenticated
using(public.current_user_role() in ('admin','teacher') or exists(
 select 1 from public.students s where s.profile_id=auth.uid() and s.class_id=teacher_assignments.class_id)
 or exists(select 1 from public.parent_students ps join public.students s on s.id=ps.student_id
 where ps.parent_id=auth.uid() and s.class_id=teacher_assignments.class_id));
drop policy if exists "admin manage teacher assignments" on public.teacher_assignments;
create policy "admin manage teacher assignments" on public.teacher_assignments for all to authenticated
using(public.current_user_role()='admin') with check(public.current_user_role()='admin');

drop policy if exists "read published learning resources" on public.learning_resources;
create policy "read published learning resources" on public.learning_resources for select to authenticated
using(is_published and (grade is null or exists(select 1 from public.students s where s.profile_id=auth.uid() and s.grade=learning_resources.grade)
 or public.current_user_role() in ('admin','teacher')));
drop policy if exists "admin manage learning resources" on public.learning_resources;
create policy "admin manage learning resources" on public.learning_resources for all to authenticated
using(public.current_user_role()='admin') with check(public.current_user_role()='admin');

drop policy if exists "student read own submissions" on public.homework_submissions;
create policy "student read own submissions" on public.homework_submissions for select to authenticated
using(public.can_access_student_record(student_id));
drop policy if exists "student submit own homework" on public.homework_submissions;
create policy "student submit own homework" on public.homework_submissions for insert to authenticated
with check(exists(select 1 from public.students s where s.id=student_id and s.profile_id=auth.uid()));
drop policy if exists "admin teacher grade submissions" on public.homework_submissions;
create policy "admin teacher grade submissions" on public.homework_submissions for update to authenticated
using(public.current_user_role() in ('admin','teacher')) with check(public.current_user_role() in ('admin','teacher'));

drop policy if exists "users read own messages" on public.messages;
create policy "users read own messages" on public.messages for select to authenticated
using(recipient_id=auth.uid() or sender_id=auth.uid() or public.current_user_role()='admin');
drop policy if exists "users send messages" on public.messages;
create policy "users send messages" on public.messages for insert to authenticated
with check(sender_id=auth.uid());
drop policy if exists "users update own messages" on public.messages;
create policy "users update own messages" on public.messages for update to authenticated
using(recipient_id=auth.uid()) with check(recipient_id=auth.uid());

drop policy if exists "users read own notifications" on public.notifications;
create policy "users read own notifications" on public.notifications for select to authenticated
using(recipient_id=auth.uid());
drop policy if exists "users update own notifications" on public.notifications;
create policy "users update own notifications" on public.notifications for update to authenticated
using(recipient_id=auth.uid()) with check(recipient_id=auth.uid());
drop policy if exists "admin create notifications" on public.notifications;
create policy "admin create notifications" on public.notifications for insert to authenticated
with check(public.current_user_role()='admin');

drop policy if exists "read class timetable" on public.timetable_entries;
create policy "read class timetable" on public.timetable_entries for select to authenticated
using(public.current_user_role() in ('admin','teacher') or exists(
 select 1 from public.students s where s.profile_id=auth.uid() and s.class_id=timetable_entries.class_id)
 or exists(select 1 from public.parent_students ps join public.students s on s.id=ps.student_id
 where ps.parent_id=auth.uid() and s.class_id=timetable_entries.class_id));
drop policy if exists "admin manage timetable" on public.timetable_entries;
create policy "admin manage timetable" on public.timetable_entries for all to authenticated
using(public.current_user_role()='admin') with check(public.current_user_role()='admin');

drop policy if exists "read school calendar" on public.school_events;
create policy "read school calendar" on public.school_events for select to authenticated using(true);
drop policy if exists "admin manage school calendar" on public.school_events;
create policy "admin manage school calendar" on public.school_events for all to authenticated
using(public.current_user_role()='admin') with check(public.current_user_role()='admin');

drop policy if exists "read published quizzes" on public.quizzes;
create policy "read published quizzes" on public.quizzes for select to authenticated
using(is_published or public.current_user_role() in ('admin','teacher'));
drop policy if exists "admin manage quizzes" on public.quizzes;
create policy "admin manage quizzes" on public.quizzes for all to authenticated
using(public.current_user_role()='admin') with check(public.current_user_role()='admin');
drop policy if exists "read quiz questions" on public.quiz_questions;
create policy "read quiz questions" on public.quiz_questions for select to authenticated
using(exists(select 1 from public.quizzes q where q.id=quiz_id and (q.is_published or public.current_user_role() in ('admin','teacher'))));
drop policy if exists "admin manage quiz questions" on public.quiz_questions;
create policy "admin manage quiz questions" on public.quiz_questions for all to authenticated
using(public.current_user_role()='admin') with check(public.current_user_role()='admin');
drop policy if exists "read own quiz attempts" on public.quiz_attempts;
create policy "read own quiz attempts" on public.quiz_attempts for select to authenticated
using(public.can_access_student_record(student_id));
drop policy if exists "student submit quiz attempt" on public.quiz_attempts;
create policy "student submit quiz attempt" on public.quiz_attempts for insert to authenticated
with check(exists(select 1 from public.students s where s.id=student_id and s.profile_id=auth.uid()));
drop policy if exists "admin grade quiz attempts" on public.quiz_attempts;
create policy "admin grade quiz attempts" on public.quiz_attempts for update to authenticated
using(public.current_user_role() in ('admin','teacher')) with check(public.current_user_role() in ('admin','teacher'));

drop policy if exists "read own achievements" on public.student_achievements;
create policy "read own achievements" on public.student_achievements for select to authenticated
using(public.can_access_student_record(student_id));
drop policy if exists "admin manage achievements" on public.student_achievements;
create policy "admin manage achievements" on public.student_achievements for all to authenticated
using(public.current_user_role()='admin') with check(public.current_user_role()='admin');

drop policy if exists "read own certificates" on public.certificates;
create policy "read own certificates" on public.certificates for select to authenticated
using(public.can_access_student_record(student_id));
drop policy if exists "admin manage certificates" on public.certificates;
create policy "admin manage certificates" on public.certificates for all to authenticated
using(public.current_user_role()='admin') with check(public.current_user_role()='admin');

-- Default subjects for the academy; safe on repeated deployment.
insert into public.subjects(name) values
('Mathematics'),('English'),('Amharic'),('General Science'),('ICT'),('Social Studies')
on conflict(name) do nothing;
