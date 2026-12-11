-- Allow the trusted admin-create-account Edge Function to create student records.
-- service_role is used only on the server and must never be exposed in browser code.
GRANT USAGE ON SCHEMA public TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.students TO service_role;
