# Ethio-Oxford Academy Portal

A mobile-friendly school portal starter built with Supabase Auth and database access.

## Included in this repository
- Email/password sign-in using Supabase Auth.
- Role-aware navigation for admin, teacher, and parent accounts.
- Initial school modules: students, teachers, classes, attendance, exams/results, homework, payments, reports, and parent portal.
- Database schema and Row Level Security policies in `supabase/schema.sql`.
- Parent-facing row policies that limit student, attendance, result, and payment records to linked children.

## Required setup before using real school data
1. Open the Supabase project connected in `index.html`.
2. In **SQL Editor**, run all of `supabase/schema.sql`.
3. In **Authentication > Users**, create an account for each staff member and parent.
4. Add a matching row in `public.profiles` for each account. Use role `admin`, `teacher`, or `parent`. The profile `id` must be the Auth user's UUID.
5. Add students and parent-child links in `public.parent_students` before parents sign in.
6. Test with separate admin, teacher, and parent accounts. Confirm a parent can only see their own linked children.

Example profile setup (replace the UUID and name):
```sql
insert into public.profiles (id, full_name, role)
values ('AUTH-USER-UUID', 'School Administrator', 'admin');
```

## Security notes
- The browser uses only the Supabase publishable key. Never add a Supabase service-role key to this repository.
- Keep Row Level Security enabled. Review policies before importing real student data.
- Parent-child links are sensitive: only administrators should create or change them.
- Do not use real student information until the database policies and account roles have been tested.

## Current implementation status
The current portal provides authentication, role-based menu visibility, and read-only list views for configured tables. Create/edit forms, attendance entry, exam marking, fee workflows, report exports, and complete parent progress screens are not implemented yet. These require the next development phase and end-to-end testing against the live Supabase project.
