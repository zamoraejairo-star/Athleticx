-- ============================================================
--  ATHLETICX · esquema de base de datos (Supabase / PostgreSQL)
--  Se puede volver a ejecutar sin borrar datos.
-- ============================================================
create extension if not exists pgcrypto;

-- ---------- administradores ----------
create table if not exists public.administradores (
  user_id uuid primary key references auth.users(id) on delete cascade,
  email   text,
  rol     text not null default 'owner' check (rol in ('owner', 'staff')),
  creado  timestamptz not null default now()
);
alter table public.administradores enable row level security;

create or replace function public.es_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.administradores where user_id = auth.uid())
$$;
create or replace function public.es_owner() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.administradores where user_id = auth.uid() and rol = 'owner')
$$;
create or replace function public.mi_rol() returns text
language sql stable security definer set search_path = public as $$
  select rol from public.administradores where user_id = auth.uid()
$$;

drop policy if exists adm_ver on public.administradores;
create policy adm_ver on public.administradores for select to authenticated
  using (user_id = auth.uid() or public.es_owner());

-- ---------- documentos (miembros, planes, productos, ventas, clases, ajustes...) ----------
create table if not exists public.docs (
  col        text not null,
  id         text not null,
  data       jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now(),
  primary key (col, id)
);
create index if not exists docs_token_idx on public.docs ((data->>'portalToken')) where col = 'members';
create index if not exists docs_sesion_idx on public.docs ((data->>'date')) where col = 'sessions';
create index if not exists docs_venta_idx on public.docs ((data->>'memberId')) where col = 'sales';

create or replace function public.tg_docs_touch() returns trigger language plpgsql as $$
begin new.updated_at = now(); return new; end $$;
drop trigger if exists trg_docs_touch on public.docs;
create trigger trg_docs_touch before insert or update on public.docs for each row execute function public.tg_docs_touch();

alter table public.docs enable row level security;
drop policy if exists docs_owner on public.docs;
create policy docs_owner on public.docs for all to authenticated
  using (public.es_owner()) with check (public.es_owner());
drop policy if exists docs_staff on public.docs;
create policy docs_staff on public.docs for all to authenticated
  using (public.es_admin() and col not in ('labEvals', 'staff', 'settings'))
  with check (public.es_admin() and col not in ('labEvals', 'staff', 'settings'));
drop policy if exists docs_staff_ajustes on public.docs;
create policy docs_staff_ajustes on public.docs for select to authenticated
  using (public.es_admin() and col = 'settings');

revoke all on public.docs from anon;
revoke all on public.administradores from anon;

do $$ begin
  alter publication supabase_realtime add table public.docs;
exception when duplicate_object then null; when undefined_object then null; end $$;

-- ---------- intentos de acceso al portal (bloqueo tras 5 PIN incorrectos) ----------
create table if not exists public.portal_intentos (
  token text primary key,
  fallos int not null default 0,
  bloqueado_hasta timestamptz
);
alter table public.portal_intentos enable row level security;
revoke all on public.portal_intentos from anon, authenticated;

-- ---------- ajustes del portal (con valores por defecto) ----------
create or replace function public._portal_cfg() returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('activo', true, 'cupo', 12, 'cancelHoras', 2, 'dias', 7, 'bloquearDeuda', false, 'whatsapp', '573502603341')
         || coalesce((select data from public.docs where col = 'settings' and id = 'portal'), '{}'::jsonb)
$$;

-- ---------- autenticación del usuario por enlace + PIN ----------
-- Devuelve null si todo está bien, o el código de error (el contador de fallos se conserva porque no se lanza excepción).
create or replace function public._portal_check(p_token text, p_pin text) returns text
language plpgsql security definer set search_path = public as $$
declare d public.docs; i public.portal_intentos; tel text; pin text := regexp_replace(coalesce(p_pin, ''), '\D', '', 'g');
begin
  if p_token is null or length(p_token) < 20 then return 'ENLACE_INVALIDO'; end if;
  select * into d from public.docs where col = 'members' and data->>'portalToken' = p_token;
  if not found then return 'ENLACE_INVALIDO'; end if;
  select * into i from public.portal_intentos where token = p_token;
  if found and i.bloqueado_hasta is not null and i.bloqueado_hasta > now() then return 'BLOQUEADO'; end if;
  tel := regexp_replace(coalesce(d.data->>'phone', ''), '\D', '', 'g');
  if length(tel) >= 4 and right(tel, 4) is distinct from pin then
    insert into public.portal_intentos(token, fallos) values (p_token, 1)
      on conflict (token) do update set
        fallos = case when portal_intentos.bloqueado_hasta is not null and portal_intentos.bloqueado_hasta <= now() then 1 else portal_intentos.fallos + 1 end,
        bloqueado_hasta = case when (case when portal_intentos.bloqueado_hasta is not null and portal_intentos.bloqueado_hasta <= now() then 1 else portal_intentos.fallos + 1 end) >= 5 then now() + interval '15 minutes' else null end;
    return 'PIN_INCORRECTO';
  end if;
  delete from public.portal_intentos where token = p_token;
  return null;
end $$;

create or replace function public._portal_miembro(p_token text) returns public.docs
language sql stable security definer set search_path = public as $$
  select * from public.docs where col = 'members' and data->>'portalToken' = p_token
$$;

-- ---------- lo que ve el usuario ----------
create or replace function public.portal_ver(p_token text, p_pin text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare d public.docs; cfg jsonb; hoy date := (now() at time zone 'America/Bogota')::date; ahora timestamp := (now() at time zone 'America/Bogota');
  res jsonb; err text;
begin
  err := public._portal_check(p_token, p_pin);
  if err is not null then return jsonb_build_object('error', err); end if;
  d := public._portal_miembro(p_token);
  cfg := public._portal_cfg();
  select jsonb_build_object(
    'miembro', jsonb_build_object('id', d.id, 'nombre', d.data->>'nombre', 'apellido', d.data->>'apellido', 'planName', d.data->>'planName',
        'start', d.data->>'start', 'expiry', d.data->>'expiry', 'price', coalesce((d.data->>'price')::numeric, 0), 'paid', coalesce((d.data->>'paid')::numeric, 0),
        'suspended', d.data->'suspended', 'joined', d.data->>'joined', 'payments', coalesce(d.data->'payments', '[]'::jsonb), 'history', coalesce(d.data->'history', '[]'::jsonb)),
    'config', jsonb_build_object('activo', cfg->'activo', 'cupo', cfg->'cupo', 'cancelHoras', cfg->'cancelHoras', 'dias', cfg->'dias', 'whatsapp', cfg->'whatsapp', 'mensaje', cfg->'mensaje'),
    'hoy', hoy,
    'ventas', coalesce((select jsonb_agg(jsonb_build_object('id', s.id, 'productName', s.data->>'productName', 'qty', s.data->'qty', 'unit', s.data->'unit', 'total', s.data->'total',
        'paid', s.data->'paid', 'date', s.data->>'date', 'delivery', s.data->>'delivery', 'packUse', s.data->'packUse', 'pack', s.data->'pack', 'flavor', s.data->>'flavor', 'payments', coalesce(s.data->'payments', '[]'::jsonb))
        order by s.data->>'date' desc) from public.docs s where s.col = 'sales' and s.data->>'memberId' = d.id), '[]'::jsonb),
    'asistencias', coalesce((select jsonb_agg(jsonb_build_object('date', c.data->>'date', 'time', c.data->>'time', 'name', c.data->>'name') order by c.data->>'date' desc, c.data->>'time' desc)
        from (select data from public.docs where col = 'sessions' and data->'attendees' @> to_jsonb(d.id) order by data->>'date' desc limit 300) c), '[]'::jsonb),
    'agenda', case when (cfg->>'activo')::boolean then coalesce((
        select jsonb_agg(jsonb_build_object('fecha', x.f, 'hora', x.h, 'nombre', coalesce(x.nombre, case when x.h < '12:00' then 'Funcional mañana' else 'Funcional tarde' end),
          'reservados', x.n, 'cupo', (cfg->>'cupo')::int, 'mia', x.mia, 'cerrada', (x.f::text || ' ' || x.h)::timestamp <= ahora) order by x.f, x.h)
        from (
          select g.f::date as f, s.h, ses.data->>'name' as nombre,
                 coalesce(jsonb_array_length(coalesce(ses.data->'booked', '[]'::jsonb)), 0) as n,
                 coalesce(ses.data->'booked' @> to_jsonb(d.id), false) as mia
          from generate_series(hoy, hoy + ((cfg->>'dias')::int - 1), interval '1 day') as g(f)
          cross join lateral (select unnest(case when extract(dow from g.f) = 0 then array[]::text[]
                                                 when extract(dow from g.f) = 6 then array['06:00','07:00','08:00','09:00']
                                                 else array['06:00','07:00','08:00','09:00','16:00','17:00','18:00','19:00','20:00'] end) as h) s
          left join public.docs ses on ses.col = 'sessions' and ses.data->>'date' = g.f::date::text and left(ses.data->>'time', 5) = s.h
        ) x), '[]'::jsonb) else '[]'::jsonb end
  ) into res;
  return res;
end $$;

-- ---------- reservar ----------
create or replace function public.portal_reservar(p_token text, p_pin text, p_fecha date, p_hora text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare d public.docs; cfg jsonb; hoy date := (now() at time zone 'America/Bogota')::date; ahora timestamp := (now() at time zone 'America/Bogota');
  ses public.docs; booked jsonb; dow int; validas text[]; ini date; fin date; sid text; err text;
begin
  err := public._portal_check(p_token, p_pin);
  if err is not null then return jsonb_build_object('error', err); end if;
  d := public._portal_miembro(p_token);
  cfg := public._portal_cfg();
  if not (cfg->>'activo')::boolean then return jsonb_build_object('error', 'RESERVAS_CERRADAS'); end if;
  dow := extract(dow from p_fecha);
  validas := case when dow = 0 then array[]::text[] when dow = 6 then array['06:00','07:00','08:00','09:00'] else array['06:00','07:00','08:00','09:00','16:00','17:00','18:00','19:00','20:00'] end;
  if not (p_hora = any(validas)) then return jsonb_build_object('error', 'HORARIO_INVALIDO'); end if;
  if p_fecha < hoy or p_fecha > hoy + ((cfg->>'dias')::int - 1) then return jsonb_build_object('error', 'FECHA_FUERA_DE_RANGO'); end if;
  if (p_fecha::text || ' ' || p_hora)::timestamp <= ahora then return jsonb_build_object('error', 'CLASE_PASADA'); end if;
  ini := nullif(d.data->>'start', '')::date; fin := nullif(d.data->>'expiry', '')::date;
  if ini is null or fin is null or p_fecha < ini or p_fecha > fin or (d.data ? 'suspended' and jsonb_typeof(d.data->'suspended') = 'object') then return jsonb_build_object('error', 'SIN_PLAN'); end if;
  if (cfg->>'bloquearDeuda')::boolean and coalesce((d.data->>'price')::numeric, 0) > coalesce((d.data->>'paid')::numeric, 0) then return jsonb_build_object('error', 'CON_DEUDA'); end if;
  perform pg_advisory_xact_lock(hashtext(p_fecha::text || p_hora));
  select * into ses from public.docs where col = 'sessions' and data->>'date' = p_fecha::text and left(data->>'time', 5) = p_hora limit 1;
  if not existe then
    sid := 'r' || substr(md5(random()::text || clock_timestamp()::text), 1, 11);
    insert into public.docs(col, id, data) values ('sessions', sid, jsonb_build_object('name', case when p_hora < '12:00' then 'Funcional mañana' else 'Funcional tarde' end,
      'date', p_fecha::text, 'time', p_hora, 'coach', '', 'attendees', '[]'::jsonb, 'booked', '[]'::jsonb, 'createdAt', to_char(now() at time zone 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')))
      returning * into ses;
  end if;
  booked := coalesce(ses.data->'booked', '[]'::jsonb);
  if booked @> to_jsonb(d.id) then return jsonb_build_object('ok', true, 'ya', true); end if;
  if jsonb_array_length(booked) >= (cfg->>'cupo')::int then return jsonb_build_object('error', 'CLASE_LLENA'); end if;
  update public.docs set data = jsonb_set(data, '{booked}', booked || to_jsonb(d.id)) where col = 'sessions' and id = ses.id;
  return jsonb_build_object('ok', true);
end $$;

-- ---------- cancelar ----------
create or replace function public.portal_cancelar(p_token text, p_pin text, p_fecha date, p_hora text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare d public.docs; cfg jsonb; ahora timestamp := (now() at time zone 'America/Bogota'); ses public.docs; err text;
begin
  err := public._portal_check(p_token, p_pin);
  if err is not null then return jsonb_build_object('error', err); end if;
  d := public._portal_miembro(p_token);
  cfg := public._portal_cfg();
  select * into ses from public.docs where col = 'sessions' and data->>'date' = p_fecha::text and left(data->>'time', 5) = p_hora limit 1;
  if not found or not coalesce(ses.data->'booked' @> to_jsonb(d.id), false) then return jsonb_build_object('ok', true); end if;
  if (p_fecha::text || ' ' || p_hora)::timestamp - ahora < make_interval(hours => (cfg->>'cancelHoras')::int) then return jsonb_build_object('error', 'CANCELACION_TARDIA'); end if;
  update public.docs set data = jsonb_set(data, '{booked}', coalesce((select jsonb_agg(v) from jsonb_array_elements(ses.data->'booked') v where v <> to_jsonb(d.id)), '[]'::jsonb))
    where col = 'sessions' and id = ses.id;
  return jsonb_build_object('ok', true);
end $$;

revoke all on function public._portal_check(text, text) from public, anon, authenticated;
revoke all on function public._portal_miembro(text) from public, anon, authenticated;
revoke all on function public._portal_cfg() from public, anon, authenticated;
grant execute on function public.portal_ver(text, text) to anon, authenticated;
grant execute on function public.portal_reservar(text, text, date, text) to anon, authenticated;
grant execute on function public.portal_cancelar(text, text, date, text) to anon, authenticated;
grant execute on function public.es_admin() to authenticated;
grant execute on function public.es_owner() to authenticated;
grant execute on function public.mi_rol() to authenticated;

-- ---------- endurecimiento ----------
revoke execute on function public.es_admin() from public, anon;
revoke execute on function public.es_owner() from public, anon;
revoke execute on function public.mi_rol() from public, anon;
grant execute on function public.es_admin() to authenticated;
grant execute on function public.es_owner() to authenticated;
grant execute on function public.mi_rol() to authenticated;
alter function public.tg_docs_touch() set search_path = public;
drop policy if exists portal_intentos_ninguna on public.portal_intentos;
create policy portal_intentos_ninguna on public.portal_intentos for select to authenticated using (false);
-- Reglas de reserva (v2): 12 h de anticipación para reservar y cancelar, máximo 2 reservas por día,
-- reservas solo dentro de la vigencia del plan y tope de sesiones si el plan tiene "sesiones" definidas.
-- Es seguro ejecutarlo varias veces. No toca datos guardados.

create or replace function public._portal_cfg() returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('activo', true, 'cupo', 12, 'cancelHoras', 12, 'anticipacion', 12, 'maxDia', 2, 'dias', 7, 'bloquearDeuda', false, 'whatsapp', '573502603341')
         || coalesce((select data from public.docs where col = 'settings' and id = 'portal'), '{}'::jsonb)
$$;

-- Cupo de sesiones del plan vigente: incl = null significa sin tope.
create or replace function public._portal_sesiones(d public.docs) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare ini date := nullif(d.data->>'start', '')::date; fin date := nullif(d.data->>'expiry', '')::date;
  hoy date := (now() at time zone 'America/Bogota')::date; incl int; us int; rs int;
begin
  select nullif(p.data->>'sesiones', '')::int into incl from public.docs p
    where p.col = 'plans' and p.data->>'name' = d.data->>'planName' limit 1;
  if ini is null or fin is null then return jsonb_build_object('incl', incl, 'usadas', 0, 'reservadas', 0, 'restantes', case when incl is null then null else 0 end); end if;
  select count(*) into us from public.docs s where s.col = 'sessions' and s.data->'attendees' @> to_jsonb(d.id)
    and (s.data->>'date')::date between ini and fin;
  select count(*) into rs from public.docs s where s.col = 'sessions' and s.data->'booked' @> to_jsonb(d.id)
    and not (s.data->'attendees' @> to_jsonb(d.id)) and (s.data->>'date')::date between greatest(ini, hoy) and fin;
  return jsonb_build_object('incl', incl, 'usadas', us, 'reservadas', rs, 'restantes', case when incl is null then null else greatest(0, incl - us - rs) end);
end $$;
revoke all on function public._portal_sesiones(public.docs) from public, anon, authenticated;

create or replace function public.portal_ver(p_token text, p_pin text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare d public.docs; cfg jsonb; hoy date := (now() at time zone 'America/Bogota')::date; ahora timestamp := (now() at time zone 'America/Bogota');
  res jsonb; err text; ant int;
begin
  err := public._portal_check(p_token, p_pin);
  if err is not null then return jsonb_build_object('error', err); end if;
  d := public._portal_miembro(p_token);
  cfg := public._portal_cfg();
  ant := coalesce((cfg->>'anticipacion')::int, 12);
  select jsonb_build_object(
    'miembro', jsonb_build_object('id', d.id, 'nombre', d.data->>'nombre', 'apellido', d.data->>'apellido', 'planName', d.data->>'planName',
        'start', d.data->>'start', 'expiry', d.data->>'expiry', 'price', coalesce((d.data->>'price')::numeric, 0), 'paid', coalesce((d.data->>'paid')::numeric, 0),
        'suspended', d.data->'suspended', 'joined', d.data->>'joined', 'payments', coalesce(d.data->'payments', '[]'::jsonb), 'history', coalesce(d.data->'history', '[]'::jsonb),
        'sesiones', public._portal_sesiones(d)),
    'config', jsonb_build_object('activo', cfg->'activo', 'cupo', cfg->'cupo', 'cancelHoras', cfg->'cancelHoras', 'anticipacion', cfg->'anticipacion', 'maxDia', cfg->'maxDia', 'dias', cfg->'dias', 'whatsapp', cfg->'whatsapp', 'mensaje', cfg->'mensaje'),
    'hoy', hoy,
    'ventas', coalesce((select jsonb_agg(jsonb_build_object('id', s.id, 'productName', s.data->>'productName', 'qty', s.data->'qty', 'unit', s.data->'unit', 'total', s.data->'total',
        'paid', s.data->'paid', 'date', s.data->>'date', 'delivery', s.data->>'delivery', 'packUse', s.data->'packUse', 'pack', s.data->'pack', 'flavor', s.data->>'flavor', 'payments', coalesce(s.data->'payments', '[]'::jsonb))
        order by s.data->>'date' desc) from public.docs s where s.col = 'sales' and s.data->>'memberId' = d.id), '[]'::jsonb),
    'asistencias', coalesce((select jsonb_agg(jsonb_build_object('date', c.data->>'date', 'time', c.data->>'time', 'name', c.data->>'name') order by c.data->>'date' desc, c.data->>'time' desc)
        from (select data from public.docs where col = 'sessions' and data->'attendees' @> to_jsonb(d.id) order by data->>'date' desc limit 300) c), '[]'::jsonb),
    'agenda', case when (cfg->>'activo')::boolean then coalesce((
        select jsonb_agg(jsonb_build_object('fecha', x.f, 'hora', x.h, 'nombre', coalesce(x.nombre, case when x.h < '12:00' then 'Funcional mañana' else 'Funcional tarde' end),
          'reservados', x.n, 'cupo', (cfg->>'cupo')::int, 'mia', x.mia,
          'cerrada', (x.f::text || ' ' || x.h)::timestamp <= ahora,
          'limite', (x.f::text || ' ' || x.h)::timestamp - ahora < make_interval(hours => ant)) order by x.f, x.h)
        from (
          select g.f::date as f, s.h, ses.data->>'name' as nombre,
                 coalesce(jsonb_array_length(coalesce(ses.data->'booked', '[]'::jsonb)), 0) as n,
                 coalesce(ses.data->'booked' @> to_jsonb(d.id), false) as mia
          from generate_series(hoy, hoy + ((cfg->>'dias')::int - 1), interval '1 day') as g(f)
          cross join lateral (select unnest(case when extract(dow from g.f) = 0 then array[]::text[]
                                                 when extract(dow from g.f) = 6 then array['06:00','07:00','08:00','09:00']
                                                 else array['06:00','07:00','08:00','09:00','16:00','17:00','18:00','19:00','20:00'] end) as h) s
          left join public.docs ses on ses.col = 'sessions' and ses.data->>'date' = g.f::date::text and left(ses.data->>'time', 5) = s.h
        ) x), '[]'::jsonb) else '[]'::jsonb end
  ) into res;
  return res;
end $$;

create or replace function public.portal_reservar(p_token text, p_pin text, p_fecha date, p_hora text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare d public.docs; cfg jsonb; hoy date := (now() at time zone 'America/Bogota')::date; ahora timestamp := (now() at time zone 'America/Bogota');
  ses public.docs; booked jsonb; dow int; validas text[]; ini date; fin date; sid text; err text;
  ant int; maxdia int; ses_info jsonb; delDia int; existe boolean;
begin
  err := public._portal_check(p_token, p_pin);
  if err is not null then return jsonb_build_object('error', err); end if;
  d := public._portal_miembro(p_token);
  cfg := public._portal_cfg();
  ant := coalesce((cfg->>'anticipacion')::int, 12); maxdia := coalesce((cfg->>'maxDia')::int, 2);
  if not (cfg->>'activo')::boolean then return jsonb_build_object('error', 'RESERVAS_CERRADAS'); end if;
  dow := extract(dow from p_fecha);
  validas := case when dow = 0 then array[]::text[] when dow = 6 then array['06:00','07:00','08:00','09:00'] else array['06:00','07:00','08:00','09:00','16:00','17:00','18:00','19:00','20:00'] end;
  if not (p_hora = any(validas)) then return jsonb_build_object('error', 'HORARIO_INVALIDO'); end if;
  if p_fecha < hoy or p_fecha > hoy + ((cfg->>'dias')::int - 1) then return jsonb_build_object('error', 'FECHA_FUERA_DE_RANGO'); end if;
  if (p_fecha::text || ' ' || p_hora)::timestamp <= ahora then return jsonb_build_object('error', 'CLASE_PASADA'); end if;
  ini := nullif(d.data->>'start', '')::date; fin := nullif(d.data->>'expiry', '')::date;
  if ini is null or fin is null or (d.data ? 'suspended' and jsonb_typeof(d.data->'suspended') = 'object') then return jsonb_build_object('error', 'SIN_PLAN'); end if;
  if p_fecha > fin then return jsonb_build_object('error', 'PLAN_VENCE', 'hasta', fin); end if;
  if p_fecha < ini then return jsonb_build_object('error', 'PLAN_NO_INICIA', 'desde', ini); end if;
  if (cfg->>'bloquearDeuda')::boolean and coalesce((d.data->>'price')::numeric, 0) > coalesce((d.data->>'paid')::numeric, 0) then return jsonb_build_object('error', 'CON_DEUDA'); end if;
  perform pg_advisory_xact_lock(hashtext(d.id));
  perform pg_advisory_xact_lock(hashtext(p_fecha::text || p_hora));
  select * into ses from public.docs where col = 'sessions' and data->>'date' = p_fecha::text and left(data->>'time', 5) = p_hora limit 1;
  existe := found;
  if existe and coalesce(ses.data->'booked' @> to_jsonb(d.id), false) then return jsonb_build_object('ok', true, 'ya', true); end if;
  if (p_fecha::text || ' ' || p_hora)::timestamp - ahora < make_interval(hours => ant) then return jsonb_build_object('error', 'ANTICIPACION', 'horas', ant); end if;
  select count(*) into delDia from public.docs s where s.col = 'sessions' and s.data->>'date' = p_fecha::text and s.data->'booked' @> to_jsonb(d.id);
  if delDia >= maxdia then return jsonb_build_object('error', 'LIMITE_DIA', 'max', maxdia); end if;
  ses_info := public._portal_sesiones(d);
  if ses_info->>'incl' is not null and (ses_info->>'restantes')::int <= 0 then return jsonb_build_object('error', 'SIN_SESIONES'); end if;
  if not existe then
    sid := 'r' || substr(md5(random()::text || clock_timestamp()::text), 1, 11);
    insert into public.docs(col, id, data) values ('sessions', sid, jsonb_build_object('name', case when p_hora < '12:00' then 'Funcional mañana' else 'Funcional tarde' end,
      'date', p_fecha::text, 'time', p_hora, 'coach', '', 'attendees', '[]'::jsonb, 'booked', '[]'::jsonb, 'createdAt', to_char(now() at time zone 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')))
      returning * into ses;
  end if;
  booked := coalesce(ses.data->'booked', '[]'::jsonb);
  if jsonb_array_length(booked) >= (cfg->>'cupo')::int then return jsonb_build_object('error', 'CLASE_LLENA'); end if;
  update public.docs set data = jsonb_set(data, '{booked}', booked || to_jsonb(d.id)) where col = 'sessions' and id = ses.id;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.portal_cancelar(p_token text, p_pin text, p_fecha date, p_hora text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare d public.docs; cfg jsonb; ahora timestamp := (now() at time zone 'America/Bogota'); ses public.docs; err text; ant int;
begin
  err := public._portal_check(p_token, p_pin);
  if err is not null then return jsonb_build_object('error', err); end if;
  d := public._portal_miembro(p_token);
  cfg := public._portal_cfg();
  ant := coalesce((cfg->>'cancelHoras')::int, 12);
  select * into ses from public.docs where col = 'sessions' and data->>'date' = p_fecha::text and left(data->>'time', 5) = p_hora limit 1;
  if not found or not coalesce(ses.data->'booked' @> to_jsonb(d.id), false) then return jsonb_build_object('ok', true); end if;
  if (p_fecha::text || ' ' || p_hora)::timestamp - ahora < make_interval(hours => ant) then return jsonb_build_object('error', 'CANCELACION_TARDIA', 'horas', ant); end if;
  update public.docs set data = jsonb_set(data, '{booked}', coalesce((select jsonb_agg(v) from jsonb_array_elements(ses.data->'booked') v where v <> to_jsonb(d.id)), '[]'::jsonb))
    where col = 'sessions' and id = ses.id;
  return jsonb_build_object('ok', true);
end $$;

grant execute on function public.portal_ver(text, text) to anon, authenticated;
grant execute on function public.portal_reservar(text, text, date, text) to anon, authenticated;
grant execute on function public.portal_cancelar(text, text, date, text) to anon, authenticated;
