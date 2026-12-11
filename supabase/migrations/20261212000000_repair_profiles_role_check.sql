-- Repair the live profiles role constraint without changing existing accounts.
-- The account-creation function sends exactly: admin, teacher, parent, student.
DO $$
DECLARE c record;
BEGIN
  IF to_regclass('public.profiles') IS NULL THEN
    RAISE EXCEPTION 'public.profiles table does not exist';
  END IF;

  FOR c IN
    SELECT conname
    FROM pg_constraint
    WHERE conrelid = 'public.profiles'::regclass
      AND contype = 'c'
      AND (conname = 'profiles_role_check' OR pg_get_constraintdef(oid) ILIKE '%role%')
  LOOP
    EXECUTE format('ALTER TABLE public.profiles DROP CONSTRAINT %I', c.conname);
  END LOOP;

  ALTER TABLE public.profiles
    ADD CONSTRAINT profiles_role_check
    CHECK (role IN ('admin', 'teacher', 'parent', 'student')) NOT VALID;

  ALTER TABLE public.profiles
    VALIDATE CONSTRAINT profiles_role_check;
END $$;
