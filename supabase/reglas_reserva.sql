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

-- 2026-12-20: portal_reservar bloquea por deuda vencida (plan: soldOn/start; ventas: date) con gracia settings/portal.diasDeuda (default 7). Aplicado vía MCP.

-- 2026-12-21: notificaciones push (ntfy.sh) — aplicado vía MCP (migración notificaciones_ntfy):
--   pg_net, tablas notif_cfg/notif_log (sin acceso anon), _notificar(), trigger tg_notif_solicitud (requests),
--   avisos en portal_reservar y staff_asistencia (1 por clase / 3 h), portal_reportar_pago (kind 'pago').

-- 2026-12-23: avisos a usuarios — tabla aviso_lecturas + portal_avisos / portal_aviso_leer / avisos_lecturas (migración avisos_usuarios, aplicada vía MCP).

-- 2026-12-24: renovación automática — auto_renovar() (cron diario 05:10 UTC = 00:10 Bogotá) y auto_renovar_ahora() (admin), migración renovacion_automatica aplicada vía MCP.
--   members.autoRenew (bool), members.autoPend {from, until}; margen de 15 días: se confirma con pago o asistencia, si no se restaura el plan anterior (queda en removedPlans).

-- Migración aplicada: precios_anuales_descuentos_permanencia
-- _plan_precio (plan.prices por año), _desc_regla (settings/descuentos), portal_autorenovar_cancelar (error PERMANENCIA),
-- portal_ver/portal_solicitar con descuento portal, auto_renovar con precio de permanencia/año y unidades w/y.

-- Migración aplicada: referidos_horario_diurno
-- _fid_cfg, _horario_pct, _ref_stats, trigger tg_ref_efectivo (marca refEfectivo al pagar el plan completo), portal_beneficios,
-- auto_renovar aplica descuento por horario de día solo al precio del plan.

-- Migración aplicada: comision_referidos (_com_info, _fid_cfg con comPct/comMeses/comTope, portal_beneficios.com, auto_renovar suma comisión)
-- Migración aplicada: avisos_imagen (portal_avisos devuelve 'imagen')
-- Migración aplicada: staff_caja_ventas_cobros (staff_caja, staff_vender, staff_cobrar, _caja_check, _medios_pago; staff_ver devuelve 'caja'; permiso member.cajaPerm)
