-- =============================================================
-- SAREEM cost DB — contractor payments v2 (مستخلصات المقاولين)
-- المستخلص نوعان: «دفعات» مربوط بجدول الدفعات التعاقدية،
-- و«تشطيب» بكميات البنود. بالإضافة إلى: صرف الدفعة المقدمة
-- وإفراج المحتجز كأحداث منفصلة، وضريبة القيمة المضافة.
-- Run in the Supabase SQL editor as postgres. Re-runnable.
--
-- DEPENDENCY: user-roles.sql + project-contractors.sql must
-- already be applied (reuses is_active_user / role_in).
--
-- If you previously ran the OLD contractors-payments.sql, this
-- script upgrades it in place (kind constraint is replaced; the
-- schedule table is added). Old rows with kind 'sum' would block
-- the new constraint — delete them first if any exist.
--
-- NOTE: money columns are nullable-with-default on purpose — the
-- client upserts rows with explicit nulls for columns a row lacks.
-- =============================================================

-- ---------- 1) contract terms on project_contractors ----------
alter table public.project_contractors
  add column if not exists advance_amount       numeric(14,2) default 0,
  add column if not exists advance_recovery_pct numeric(5,2)  default 0,
  add column if not exists retention_pct        numeric(5,2)  default 0,
  add column if not exists vat_pct              numeric(5,2)  default 15;

-- ---------- 2) جدول الدفعات التعاقدية (مقاول الدفعات) ----------
create table if not exists public.contractor_payment_schedule (
  id            text primary key,
  contractor_id text not null references public.project_contractors(id) on delete cascade,
  project_id    text not null references public.projects(id) on delete cascade,
  description   text not null,
  pay_condition text default '',
  pct           numeric(7,4) default 0,
  amount        numeric(14,2) default 0,
  sort          numeric(10,2) default 0,
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now()
);

-- ---------- 3) بنود التعاقد (مقاول التشطيب) ----------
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

-- ---------- 4) المستخلصات وأحداث الدفع ----------
-- kind: 'installment' = مستخلص دفعة من الجدول | 'qty' = مستخلص تشطيب
--       'advance' = صرف الدفعة المقدمة | 'release' = إفراج محتجز
create table if not exists public.contractor_payments (
  id                text primary key,
  contractor_id     text not null references public.project_contractors(id) on delete cascade,
  project_id        text not null references public.projects(id) on delete cascade,
  kind              text not null default 'installment',
  schedule_id       text,
  pdate             date default current_date,
  description       text default '',
  gross             numeric(14,2) default 0,
  advance_ded       numeric(14,2) default 0,
  retention_ded     numeric(14,2) default 0,
  manual_ded        numeric(14,2) default 0,
  manual_ded_reason text default '',
  net               numeric(14,2) default 0,
  vat_pct           numeric(5,2) default 0,
  vat_amount        numeric(14,2) default 0,
  total_with_vat    numeric(14,2) default 0,
  skip_retention    boolean default false,
  skip_advance      boolean default false,
  completion_pct    numeric(5,2),
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now()
);

-- upgrade an existing (v1) table: create-if-not-exists can't add columns, so a
-- DB that already ran the old script keeps its 17-column shape unless we ALTER.
alter table public.contractor_payments
  add column if not exists schedule_id     text,
  add column if not exists vat_pct         numeric(5,2)  default 0,
  add column if not exists vat_amount      numeric(14,2) default 0,
  add column if not exists total_with_vat  numeric(14,2) default 0;

do $$
begin
  alter table public.contractor_payments drop constraint if exists contractor_payments_kind_check;
  alter table public.contractor_payments add constraint contractor_payments_kind_check
    check (kind in ('installment','qty','advance','release'));
exception when check_violation then
  raise exception 'old payment rows with kind sum/release exist — review then delete them, and re-run';
end $$;

-- ---------- 5) بنود الكميات داخل مستخلص التشطيب ----------
create table if not exists public.payment_qty_rows (
  id          text primary key,
  payment_id  text not null references public.contractor_payments(id) on delete cascade,
  item_id     text not null references public.contractor_items(id) on delete cascade,
  qty         numeric(14,3) default 0,
  unit_price  numeric(14,2) default 0,
  line_total  numeric(14,2) default 0
);

alter table public.contractor_payment_schedule enable row level security;
alter table public.contractor_items            enable row level security;
alter table public.contractor_payments         enable row level security;
alter table public.payment_qty_rows            enable row level security;

grant select, insert, update, delete on public.contractor_payment_schedule to authenticated;
grant select, insert, update, delete on public.contractor_items            to authenticated;
grant select, insert, update, delete on public.contractor_payments         to authenticated;
grant select, insert, update, delete on public.payment_qty_rows            to authenticated;

-- ---------- updated_at touch triggers ----------
create or replace function public.touch_updated_at() returns trigger
language plpgsql as $$
begin
  new.updated_at := now();
  return new;
end $$;

drop trigger if exists contractor_payment_schedule_touch_trg on public.contractor_payment_schedule;
create trigger contractor_payment_schedule_touch_trg before update on public.contractor_payment_schedule
  for each row execute function public.touch_updated_at();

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
  foreach t in array array['contractor_payment_schedule','contractor_items','contractor_payments','payment_qty_rows'] loop
    foreach p in array array['sel','ins','upd','del'] loop
      execute format('drop policy if exists %I on public.%I', p, t);
    end loop;
  end loop;
end $$;

do $$
declare t text;
begin
  foreach t in array array['contractor_payment_schedule','contractor_items','contractor_payments','payment_qty_rows'] loop
    execute format($f$ create policy sel on public.%I for select to authenticated
      using (public.is_active_user() and public.role_in('admin','owner','data_entry')) $f$, t);
    execute format($f$ create policy ins on public.%I for insert to authenticated
      with check (public.is_active_user() and public.role_in('admin','data_entry')) $f$, t);
    execute format($f$ create policy upd on public.%I for update to authenticated
      using (public.is_active_user() and public.role_in('admin','data_entry'))
      with check (public.is_active_user() and public.role_in('admin','data_entry')) $f$, t);
    execute format($f$ create policy del on public.%I for delete to authenticated
      using (public.role_in('admin','data_entry')) $f$, t);
  end loop;
end $$;

-- ---------- proof ----------
select table_name, column_name
from information_schema.columns
where table_schema = 'public'
  and ((table_name = 'project_contractors' and column_name in ('advance_amount','advance_recovery_pct','retention_pct','vat_pct'))
    or table_name in ('contractor_payment_schedule','contractor_items','contractor_payments','payment_qty_rows'))
order by table_name, column_name;
