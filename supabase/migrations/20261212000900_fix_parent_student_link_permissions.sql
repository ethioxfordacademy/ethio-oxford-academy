-- Ensure the server-side account-creation Edge Function can manage parent-child links.
grant usage on schema public to service_role;
grant select, insert, update, delete on table public.parent_students to service_role;
notify pgrst, 'reload schema';
