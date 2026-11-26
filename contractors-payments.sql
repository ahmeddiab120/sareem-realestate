-- =============================================================
-- SAREEM cost DB — contractor payments (مستخلصات المقاولين)
-- Adds: contract terms on project_contractors (advance + retention),
-- and 3 new tables: contractor_items (بنود التعاقد),
-- contractor_payments (المستخلصات), payment_qty_rows (بنود الكميات
-- داخل مستخلص).
-- Run in the Supabase SQL editor as postgres. Re-runnable.
--
-- DEPENDENCY: user-roles.sql + project-contractors.sql must already
-- be applied (reuses is_active_user / role_in).
--
-- NOTE: money columns are nullable-with-default on purpose — the
-- client upserts rows with explicit nulls for columns a row lacks.
-- =============================================================

-- ---------- 1) contract terms on project_contractors ----------
alter table public.project_contractors
  add column if not exists advance_amount       numeric(14,2) default 0,
  add column if not exists advance_recovery_pct numeric(5,2)  default 0,
  add column if not exists retention_pct        numeric(5,2)  default 0;

-- ---------- 2) بنود التعاقد (BOQ items per contractor) ----------
create table if not exists public.contractor_items (
  id            text primary key,
  contractor_id text not null references public.project_contractors(id) on delete cascade,
  project_id    text not null references public.projects(id) on delete cascade,
  name          text not null,
  unit          text default 'م²',
  contract_qty  numeric(14,3) default 0,
  unit_price    numeric(14,2) default 0,
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now()
);

-- ---------- 3) المستخلصات ----------
-- kind: 'qty' = كميات بنود | 'sum' = مبلغ دفعة | 'release' = إفراج محتجز
create table if not exists public.contractor_payments (
  id                text primary key,
  contractor_id     text not null references public.project_contractors(id) on delete cascade,
  project_id        text not null references public.projects(id) on delete cascade,
  kind              text not null default 'qty' check (kind in ('qty','sum','release')),
  pdate             date default current_date,
  description       text default '',
  gross             numeric(14,2) default 0,
  advance_ded       numeric(14,2) default 0,
  retention_ded     numeric(14,2) default 0,
  manual_ded        numeric(14,2) default 0,
  manual_ded_reason text default '',
  net               numeric(14,2) default 0,
  skip_retention    boolean default false,
  skip_advance      boolean default false,
  completion_pct    numeric(5,2),
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now()
);

-- ---------- 4) بنود الكميات داخل مستخلص 'qty' ----------
create table if not exists public.payment_qty_rows (
  id          text primary key,
  payment_id  text not null references public.contractor_payments(id) on delete cascade,
  item_id     text not null references public.contractor_items(id) on delete cascade,
  qty         numeric(14,3) default 0,
  unit_price  numeric(14,2) default 0,
  line_total  numeric(14,2) default 0
);

alter table public.contractor_items    enable row level security;
alter table public.contractor_payments enable row level security;
alter table public.payment_qty_rows    enable row level security;

grant select, insert, update, delete on public.contractor_items    to authenticated;
grant select, insert, update, delete on public.contractor_payments to authenticated;
grant select, insert, update, delete on public.payment_qty_rows    to authenticated;

-- ---------- updated_at touch triggers (shared fn from conflict-guard.sql,
-- redefined here so this script also works standalone) ----------
create or replace function public.touch_updated_at() returns trigger
language plpgsql as $$
begin
  new.updated_at := now();
  return new;
end $$;

drop trigger if exists contractor_items_touch_trg on public.contractor_items;
create trigger contractor_items_touch_trg before update on public.contractor_items
  for each row execute function public.touch_updated_at();

drop trigger if exists contractor_payments_touch_trg on public.contractor_payments;
create trigger contractor_payments_touch_trg before update on public.contractor_payments
  for each row execute function public.touch_updated_at();

-- ---------- RLS: financial data — admin + owner read, admin + data_entry write ----------
do $$
declare t text; p text;
begin
  foreach t in array array['contractor_items','contractor_payments','payment_qty_rows'] loop
    foreach p in array array['sel','ins','upd','del'] loop
      execute format('drop policy if exists %I on public.%I', p, t);
    end loop;
  end loop;
end $$;

create policy sel on public.contractor_items for select to authenticated
  using (public.is_active_user() and public.role_in('admin','owner','data_entry'));
create policy ins on public.contractor_items for insert to authenticated
  with check (public.is_active_user() and public.role_in('admin','data_entry'));
create policy upd on public.contractor_items for update to authenticated
  using (public.is_active_user() and public.role_in('admin','data_entry'))
  with check (public.is_active_user() and public.role_in('admin','data_entry'));
create policy del on public.contractor_items for delete to authenticated
  using (public.role_in('admin','data_entry'));

create policy sel on public.contractor_payments for select to authenticated
  using (public.is_active_user() and public.role_in('admin','owner','data_entry'));
create policy ins on public.contractor_payments for insert to authenticated
  with check (public.is_active_user() and public.role_in('admin','data_entry'));
create policy upd on public.contractor_payments for update to authenticated
  using (public.is_active_user() and public.role_in('admin','data_entry'))
  with check (public.is_active_user() and public.role_in('admin','data_entry'));
create policy del on public.contractor_payments for delete to authenticated
  using (public.role_in('admin','data_entry'));

create policy sel on public.payment_qty_rows for select to authenticated
  using (public.is_active_user() and public.role_in('admin','owner','data_entry'));
create policy ins on public.payment_qty_rows for insert to authenticated
  with check (public.is_active_user() and public.role_in('admin','data_entry'));
create policy upd on public.payment_qty_rows for update to authenticated
  using (public.is_active_user() and public.role_in('admin','data_entry'))
  with check (public.is_active_user() and public.role_in('admin','data_entry'));
create policy del on public.payment_qty_rows for delete to authenticated
  using (public.role_in('admin','data_entry'));

-- ---------- proof ----------
select table_name, column_name
from information_schema.columns
where table_schema = 'public'
  and ((table_name = 'project_contractors' and column_name in ('advance_amount','advance_recovery_pct','retention_pct'))
    or table_name in ('contractor_items','contractor_payments','payment_qty_rows'))
order by table_name, column_name;
