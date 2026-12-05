-- Event Schedule: stop sign-ups from making themselves admin.
--
-- Before this, the page picked the new user's role in the browser
-- ("no invite? then admin") and the database accepted whatever it was
-- sent. Anyone could sign up, become admin, and edit or delete every
-- event, performer, invite and teammate. People removed from the team
-- could also still read everything.
--
-- After this:
--   * The database picks a new user's role. Invited email -> the
--     invite's role. No invite -> 'pending' (no access) unless the
--     team has no admin at all, in which case the first person in
--     becomes admin.
--   * Only an admin can change anyone's role. People can't change
--     their own role, email or invited_by. The last admin can't be
--     demoted or removed.
--   * Only active team members (admin, manager, scheduler, viewer) can
--     read events, performers, the team list and the activity log, or
--     write to the activity log. Pending and removed accounts see
--     nothing.
--
-- Safe to run more than once. Run it in the Supabase SQL editor for
-- the Event Schedule project.

begin;

-- Allow the new 'pending' role (the original check only listed
-- admin, manager, scheduler, viewer and disabled)
alter table public.profiles drop constraint if exists profiles_role_check;
alter table public.profiles add constraint profiles_role_check
  check (role = any (array['admin','manager','scheduler','viewer','pending','disabled']));

-- ---------------------------------------------------------------
-- Helpers (security definer so policies can use them without
-- recursing into profiles' own row-level security)
-- ---------------------------------------------------------------
create or replace function public.my_role()
returns text
language sql
stable
security definer
set search_path = public
as $$
  select role from public.profiles where id = auth.uid()
$$;

create or replace function public.is_active_member()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select coalesce(public.my_role() in ('admin','manager','scheduler','viewer'), false)
$$;

revoke all on function public.my_role() from public, anon;
revoke all on function public.is_active_member() from public, anon;
grant execute on function public.my_role() to authenticated;
grant execute on function public.is_active_member() to authenticated;

-- ---------------------------------------------------------------
-- New profile: the database picks the role, not the browser
-- ---------------------------------------------------------------
create or replace function public.profiles_before_insert()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_email text := lower(coalesce(auth.jwt() ->> 'email', ''));
  v_invite public.invites%rowtype;
begin
  -- Service role and the SQL editor (no signed-in user) can set anything.
  if coalesce(auth.role(), '') not in ('anon', 'authenticated') then
    return new;
  end if;

  if auth.uid() is null or new.id is distinct from auth.uid() then
    raise exception 'You can only create your own profile';
  end if;

  if v_email <> '' then
    new.email := v_email;
  end if;
  new.created_at := now();

  select * into v_invite
  from public.invites
  where lower(email) = v_email and v_email <> ''
  limit 1;

  if found and v_invite.role in ('admin','manager','scheduler','viewer') then
    new.role := v_invite.role;
    new.invited_by := v_invite.invited_by;
    delete from public.invites where lower(email) = v_email;
  elsif not exists (select 1 from public.profiles where role = 'admin') then
    new.role := 'admin';          -- brand-new team: first person in runs it
    new.invited_by := null;
  else
    new.role := 'pending';        -- not invited: no access until an admin adds them
    new.invited_by := null;
  end if;

  return new;
end;
$$;

drop trigger if exists profiles_before_insert on public.profiles;
create trigger profiles_before_insert
  before insert on public.profiles
  for each row execute function public.profiles_before_insert();

-- ---------------------------------------------------------------
-- Profile updates: only admins change roles; nobody changes their
-- own id, email or invited_by; the last admin stays an admin
-- ---------------------------------------------------------------
create or replace function public.profiles_before_update()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  if coalesce(auth.role(), '') not in ('anon', 'authenticated') then
    return new;
  end if;

  new.id := old.id;
  new.created_at := old.created_at;

  if new.id = auth.uid() then
    new.email := old.email;
    new.invited_by := old.invited_by;
  end if;

  if new.role is distinct from old.role then
    if public.my_role() is distinct from 'admin' then
      raise exception 'Only an admin can change roles';
    end if;
    if new.role not in ('admin','manager','scheduler','viewer','pending','disabled') then
      raise exception 'Unknown role %', new.role;
    end if;
    if old.role = 'admin'
       and not exists (select 1 from public.profiles
                       where role = 'admin' and id <> old.id) then
      raise exception 'The team needs at least one admin';
    end if;
  end if;

  return new;
end;
$$;

drop trigger if exists profiles_before_update on public.profiles;
create trigger profiles_before_update
  before update on public.profiles
  for each row execute function public.profiles_before_update();

revoke all on function public.profiles_before_insert() from public, anon, authenticated;
revoke all on function public.profiles_before_update() from public, anon, authenticated;

-- ---------------------------------------------------------------
-- Policies
-- ---------------------------------------------------------------

-- profiles
drop policy if exists "Anyone authenticated can read profiles" on public.profiles;
drop policy if exists "Users can read own profile" on public.profiles;
drop policy if exists "Active members can read profiles" on public.profiles;
drop policy if exists "Admins can update any profile" on public.profiles;
drop policy if exists "Users can update own profile" on public.profiles;
drop policy if exists "Users can insert own profile" on public.profiles;

create policy "Users can read own profile" on public.profiles
  for select to authenticated using (id = auth.uid());
create policy "Active members can read profiles" on public.profiles
  for select to authenticated using (public.is_active_member());
create policy "Users can insert own profile" on public.profiles
  for insert to authenticated with check (id = auth.uid());
create policy "Users can update own profile" on public.profiles
  for update to authenticated using (id = auth.uid()) with check (id = auth.uid());
create policy "Admins can update any profile" on public.profiles
  for update to authenticated using (public.my_role() = 'admin') with check (public.my_role() = 'admin');

-- events
drop policy if exists "Anyone authenticated can read events" on public.events;
drop policy if exists "Active members can read events" on public.events;
create policy "Active members can read events" on public.events
  for select to authenticated using (public.is_active_member());

-- performers (holds contact details and prices)
drop policy if exists "Anyone authenticated can read performers" on public.performers;
drop policy if exists "Active members can read performers" on public.performers;
create policy "Active members can read performers" on public.performers
  for select to authenticated using (public.is_active_member());

-- activity log
drop policy if exists "Anyone authenticated can read activity log" on public.activity_log;
drop policy if exists "Anyone authenticated can insert activity log" on public.activity_log;
drop policy if exists "Active members can read activity log" on public.activity_log;
drop policy if exists "Active members can add to activity log" on public.activity_log;
create policy "Active members can read activity log" on public.activity_log
  for select to authenticated using (public.is_active_member());
create policy "Active members can add to activity log" on public.activity_log
  for insert to authenticated
  with check (public.is_active_member()
              and lower(performed_by) = lower(coalesce(auth.jwt() ->> 'email', '')));

commit;
