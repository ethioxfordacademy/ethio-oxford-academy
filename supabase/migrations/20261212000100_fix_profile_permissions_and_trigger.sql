-- Ensure the Edge Function can update the profile created by the auth trigger.
GRANT USAGE ON SCHEMA public TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.profiles TO service_role;

-- Keep the profile role aligned with the metadata supplied by account creation.
CREATE OR REPLACE FUNCTION public.create_user_profile()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
BEGIN
  INSERT INTO public.profiles (id, full_name, role)
  VALUES (
    NEW.id,
    COALESCE(NEW.raw_user_meta_data ->> 'full_name', 'New User'),
    COALESCE(
      NULLIF(NEW.raw_user_meta_data ->> 'role', ''),
      NULLIF(NEW.raw_user_meta_data ->> 'account_type', ''),
      'student'
    )
  )
  ON CONFLICT (id) DO UPDATE
  SET
    full_name = EXCLUDED.full_name,
    role = EXCLUDED.role;

  RETURN NEW;
END;
$function$;

-- The ID-login function reads this mapping with the service role.
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.academy_login_accounts TO service_role;
