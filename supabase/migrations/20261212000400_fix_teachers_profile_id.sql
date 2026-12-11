-- Fix teacher account creation on projects where teachers.profile_id is missing.
ALTER TABLE public.teachers
  ADD COLUMN IF NOT EXISTS profile_id uuid REFERENCES public.profiles(id) ON DELETE SET NULL;

-- Keep one teacher directory record per authenticated profile.
CREATE UNIQUE INDEX IF NOT EXISTS teachers_profile_id_key
  ON public.teachers(profile_id)
  WHERE profile_id IS NOT NULL;

GRANT USAGE ON SCHEMA public TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.teachers TO service_role;

-- Refresh PostgREST's schema cache so the new column is visible immediately.
NOTIFY pgrst, 'reload schema';
