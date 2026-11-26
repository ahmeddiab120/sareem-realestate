-- =============================================================
-- SAREEM — personal todo list (المهام الشخصية)
-- Dashboard card where every user keeps their own tasks.
-- Run in the Supabase SQL editor as postgres. Re-runnable.
--
-- PRIVACY: RLS pins every row to its owner (auth.uid()) — each
-- user sees and edits ONLY their own tasks. No role check: the
-- list is personal, so every signed-in user (any role) has one.
-- =============================================================

create table if not exists public.todos (
  id         text primary key,
  user_id    uuid not null default auth.uid(),
  text       text not null,
  done       boolean not null default false,
  priority   text not null default 'normal' check (priority in ('high','mid','normal')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.todos add column if not exists user_id uuid not null default auth.uid();
alter table public.todos add column if not exists done boolean not null default false;
alter table public.todos add column if not exists priority text not null default 'normal';
alter table public.todos add column if not exists updated_at timestamptz not null default now();

-- the priority check is added separately so tables created before the
-- column existed get the constraint too, and re-runs can swap it safely
alter table public.todos drop constraint if exists todos_priority_check;
alter table public.todos add constraint todos_priority_check check (priority in ('high','mid','normal'));

alter table public.todos enable row level security;
grant select, insert, update, delete on public.todos to authenticated;

-- keep updated_at current on every edit (own trigger — no dependency on other scripts)
create or replace function public.todos_touch() returns trigger
language plpgsql as $$
begin
  new.updated_at := now();
  return new;
end $$;

drop trigger if exists todos_touch_trg on public.todos;
create trigger todos_touch_trg before update on public.todos
  for each row execute function public.todos_touch();

-- ---------- RLS ----------
-- re-runnable: clear any policy this script creates before re-creating it
do $$
declare p text;
begin
  foreach p in array array['sel','ins','upd','del'] loop
    execute format('drop policy if exists %I on public.todos', p);
  end loop;
end $$;

-- every policy: the row must belong to the signed-in user, period
create policy sel on public.todos for select to authenticated
  using (auth.uid() = user_id);
create policy ins on public.todos for insert to authenticated
  with check (auth.uid() = user_id);
create policy upd on public.todos for update to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);
create policy del on public.todos for delete to authenticated
  using (auth.uid() = user_id);

select count(*) as todo_rows from public.todos;
