-- SAREEM: atomic, database-generated purchase order numbers
-- Run as postgres in the Supabase SQL Editor AFTER resolving the currently
-- reported duplicate PO number. This script intentionally refuses to run while
-- any normalized duplicate exists; it never renumbers or deletes live orders.
-- It does not modify user_roles or any role permissions.

begin;

-- Safety preflight: unique numbers are required before the unique index can be
-- installed. Review/resolve each reported group manually before rerunning.
do $$
declare
  v_duplicates text;
begin
  select string_agg(
           format('%s (IDs: %s)', d.po_number, d.ids),
           E'\n'
         )
    into v_duplicates
  from (
    select upper(btrim(po_number)) as po_number,
           string_agg(id::text, ', ' order by id::text) as ids
    from public.purchase_orders
    where nullif(btrim(po_number), '') is not null
    group by upper(btrim(po_number))
    having count(*) > 1
  ) as d;

  if v_duplicates is not null then
    raise exception 'Duplicate purchase-order numbers must be resolved before installing central numbering.'
      using detail = v_duplicates,
            hint = 'Keep the number on the order that must retain it; assign a different number to the other order, then rerun this migration.';
  end if;
end;
$$;

-- A row per year. The upsert in the RPC serializes concurrent reservations.
create table if not exists public.purchase_order_number_counters (
  order_year integer primary key check (order_year between 2000 and 9999),
  last_number integer not null default 0 check (last_number >= 0)
);
alter table public.purchase_order_number_counters enable row level security;
revoke all on table public.purchase_order_number_counters from public, anon, authenticated;

-- Durable idempotency keys: a retry after a lost network response returns the
-- original saved order rather than creating another order.
create table if not exists public.purchase_order_creation_requests (
  request_id text primary key,
  user_id uuid not null references auth.users(id) on delete cascade,
  payload_hash text not null,
  po_id text,
  po_number text,
  created_at timestamptz not null default now()
);
alter table public.purchase_order_creation_requests enable row level security;
revoke all on table public.purchase_order_creation_requests from public, anon, authenticated;

-- Seed counters from canonical historical numbers without counting rows. The
-- RPC also checks the current maximum each time, so restoring a newer backup
-- cannot make the next generated number collide with a restored order.
insert into public.purchase_order_number_counters (order_year, last_number)
select substring(upper(btrim(po_number)) from '^PO-([0-9]{4})-')::integer,
       max(substring(upper(btrim(po_number)) from '([0-9]+)$')::integer)
from public.purchase_orders
where upper(btrim(po_number)) ~ '^PO-[0-9]{4}-[0-9]+$'
group by 1
on conflict (order_year) do update
set last_number = greatest(
  public.purchase_order_number_counters.last_number,
  excluded.last_number
);

-- Database-level guarantee, including direct REST writes and imports.
create unique index if not exists purchase_orders_po_number_normalized_uidx
  on public.purchase_orders (upper(btrim(po_number)))
  where nullif(btrim(po_number), '') is not null;

create or replace function public.create_purchase_order(
  p_request_id text,
  p_id text,
  p_project_id text,
  p_supplier_id text,
  p_order_date text,
  p_expected_delivery_date text,
  p_status text,
  p_notes text,
  p_items jsonb
) returns jsonb
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
  v_user_id uuid := auth.uid();
  v_request public.purchase_order_creation_requests%rowtype;
  v_order public.purchase_orders%rowtype;
  v_order_year integer;
  v_existing_max integer;
  v_next_number integer;
  v_po_number text;
  v_payload_hash text;
begin
  if v_user_id is null then
    raise exception 'Authentication required' using errcode = '42501';
  end if;

  if not public.is_active_user()
     or not (
       public.role_in('admin', 'data_entry')
       or (public.role_in('engineer') and p_project_id = public.user_project_id())
     ) then
    raise exception 'Not authorized to create a purchase order for this project' using errcode = '42501';
  end if;

  if nullif(btrim(p_request_id), '') is null
     or length(p_request_id) > 100
     or nullif(btrim(p_id), '') is null
     or nullif(btrim(p_project_id), '') is null
     or nullif(btrim(p_supplier_id), '') is null
     or nullif(btrim(p_order_date), '') is null then
    raise exception 'Required purchase-order fields are missing' using errcode = '22023';
  end if;

  if p_status is null
     or p_status not in ('قيد التنفيذ', 'تم التوريد بالكامل', 'تم التوريد جزئياً', 'متأخر', 'ملغي') then
    raise exception 'Invalid purchase-order status' using errcode = '22023';
  end if;

  if p_items is null or jsonb_typeof(p_items) <> 'array' then
    raise exception 'Purchase-order items must be a JSON array' using errcode = '22023';
  end if;
  if jsonb_array_length(p_items) = 0 then
    raise exception 'At least one purchase-order item is required' using errcode = '22023';
  end if;
  if exists (
    select 1
    from jsonb_array_elements(p_items) as x(item)
    where jsonb_typeof(item) <> 'object'
       or nullif(btrim(item->>'material_id'), '') is null
       or coalesce(item->>'quantity', '') !~ '^[0-9]+([.][0-9]+)?$'
       or case
            when coalesce(item->>'quantity', '') ~ '^[0-9]+([.][0-9]+)?$'
              then (item->>'quantity')::numeric <= 0
            else true
          end
  ) then
    raise exception 'Each purchase-order item needs a material and a positive quantity' using errcode = '22023';
  end if;

  v_payload_hash := md5(jsonb_build_object(
    'id', p_id,
    'project_id', p_project_id,
    'supplier_id', p_supplier_id,
    'order_date', p_order_date,
    'expected_delivery_date', p_expected_delivery_date,
    'status', p_status,
    'notes', p_notes,
    'items', p_items
  )::text);

  -- Serialize retries using the request row. Concurrent calls with the same
  -- key wait here and receive the same saved PO; different requests proceed.
  insert into public.purchase_order_creation_requests (request_id, user_id, payload_hash)
  values (p_request_id, v_user_id, v_payload_hash)
  on conflict (request_id) do nothing;

  select * into v_request
  from public.purchase_order_creation_requests
  where request_id = p_request_id
  for update;

  if not found or v_request.user_id <> v_user_id then
    raise exception 'Invalid purchase-order request key' using errcode = '42501';
  end if;
  if v_request.payload_hash <> v_payload_hash then
    raise exception 'This save request was already used with different order contents; refresh and edit the saved order instead.';
  end if;

  if v_request.po_id is not null then
    select * into v_order
    from public.purchase_orders
    where id::text = v_request.po_id;
    if not found then
      raise exception 'This request was already processed, but its order was deleted; refresh before creating another order.';
    end if;
    return jsonb_build_object('id', v_order.id, 'po_number', v_order.po_number, 'replayed', true);
  end if;

  v_order_year := extract(year from p_order_date::date)::integer;
  if v_order_year < 2000 or v_order_year > 9999 then
    raise exception 'Order date year is outside the supported range' using errcode = '22023';
  end if;

  select coalesce(max(substring(upper(btrim(po_number)) from '([0-9]+)$')::integer), 0)
    into v_existing_max
  from public.purchase_orders
  where upper(btrim(po_number)) ~ ('^PO-' || v_order_year::text || '-[0-9]+$');

  -- Atomic per-year allocation. The row lock from ON CONFLICT prevents two
  -- sessions from receiving the same sequence, even if both read the same max.
  insert into public.purchase_order_number_counters (order_year, last_number)
  values (v_order_year, v_existing_max + 1)
  on conflict (order_year) do update
    set last_number = greatest(
      public.purchase_order_number_counters.last_number,
      excluded.last_number - 1
    ) + 1
  returning last_number into v_next_number;

  v_po_number := format('PO-%s-%s', v_order_year, lpad(v_next_number::text, 4, '0'));

  -- Populate a typed row from JSON so DATE/JSON column types are handled by
  -- PostgreSQL while inserting only the app's known columns (other DB defaults
  -- such as created_at/updated_at remain intact).
  select * into v_order
  from jsonb_populate_record(
    null::public.purchase_orders,
    jsonb_build_object(
      'id', p_id,
      'po_number', v_po_number,
      'project_id', p_project_id,
      'supplier_id', p_supplier_id,
      'order_date', p_order_date,
      'expected_delivery_date', nullif(p_expected_delivery_date, ''),
      'status', p_status,
      'notes', coalesce(p_notes, ''),
      'items', p_items
    )
  );

  insert into public.purchase_orders (
    id, po_number, project_id, supplier_id, order_date,
    expected_delivery_date, status, notes, items
  ) values (
    v_order.id, v_order.po_number, v_order.project_id, v_order.supplier_id,
    v_order.order_date, v_order.expected_delivery_date, v_order.status,
    v_order.notes, v_order.items
  ) returning * into v_order;

  update public.purchase_order_creation_requests
  set po_id = v_order.id::text,
      po_number = v_order.po_number
  where request_id = p_request_id;

  return jsonb_build_object('id', v_order.id, 'po_number', v_order.po_number, 'replayed', false);
end;
$$;

revoke all on function public.create_purchase_order(text, text, text, text, text, text, text, text, jsonb) from public, anon, authenticated;
grant execute on function public.create_purchase_order(text, text, text, text, text, text, text, text, jsonb) to authenticated;

notify pgrst, 'reload schema';
commit;
