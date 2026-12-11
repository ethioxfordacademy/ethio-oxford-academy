-- Ensure teachers can message only students in classes assigned to them.
drop policy if exists "users send messages" on public.messages;
create policy "users send messages" on public.messages
for insert to authenticated
with check (
  sender_id = auth.uid()
  and (
    public.current_user_role() = 'admin'
    or (
      public.current_user_role() = 'teacher'
      and exists (
        select 1
        from public.students s
        join public.teachers t on t.profile_id = auth.uid()
        where s.profile_id = messages.recipient_id
          and public.teacher_is_assigned_to_class(s.class_id)
      )
    )
  )
);

-- Keep message reads limited to sender, recipient, or administrator.
drop policy if exists "users read own messages" on public.messages;
create policy "users read own messages" on public.messages
for select to authenticated
using (recipient_id = auth.uid() or sender_id = auth.uid() or public.current_user_role() = 'admin');

notify pgrst, 'reload schema';
