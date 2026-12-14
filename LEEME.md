# ATHLETICX · Panel administrativo y portal de usuarios

Aplicación web con base de datos real (Supabase), login para administradores y un **enlace personal por usuario**, publicada gratis en GitHub Pages.

| Archivo | Para qué sirve |
|---|---|
| `admin.html` | Panel privado (miembros, planes, ventas, clases, panel de ingresos, LAB…). Es la misma aplicación de siempre, ahora online |
| `u.html` | Página personal del usuario (`u.html?t=<enlace>`): plan, asistencias, saldo, compras, reserva de clases |
| `config.js` | URL y clave pública de Supabase y dirección pública del sitio |
| `supabase/schema.sql` | Tablas, reglas de seguridad y funciones del servidor |

## Puesta en marcha

1. **Base de datos**: en Supabase (proyecto *ATHLETICX*) → SQL Editor → pega `supabase/schema.sql` → Run.
2. **Usuarios**: Authentication → Users → Add user (correo + contraseña, *Auto Confirm*). En Authentication → Sign In / Providers → Email desactiva *Allow new users to sign up*.
3. **Dar rol** (SQL Editor):
   ```sql
   insert into public.administradores (user_id, email, rol)
   select id, email, 'owner' from auth.users where email = 'tu-correo@ejemplo.com'
   on conflict (user_id) do update set rol = 'owner';
   ```
   Para recepción usa `'staff'`: la persona entra, pide acceso con su nombre y tú le das permisos en Catálogo → Staff.
4. **Publicar**: GitHub → Settings → Pages → *Deploy from a branch* → `main` / root. El panel queda en `…/admin.html`.
5. En Supabase → Authentication → URL Configuration → *Site URL*: `…/admin.html` (para recuperar contraseña).
6. **Migrar tus datos**: en la aplicación anterior, Catálogo → Reportes → *Respaldo completo (JSON)*. En el panel nuevo, Catálogo → *Respaldo y migración* → *Importar respaldo*. No borra nada; cada miembro recibe su enlace personal.

## Cómo lo usan los usuarios

- Ficha del miembro → **Enlace personal** → copiar o enviar por WhatsApp.
- El usuario entra con los **últimos 4 dígitos de su celular**. Tras 5 intentos fallidos se bloquea 15 minutos.
- Ve su plan y días restantes, sesiones usadas, asistencias, saldo, compras, pagos y batidos de su paquete, y **reserva o cancela clases** (cupo, anticipación y días configurables en Catálogo → Portal de usuarios).
- Tú ves las reservas en cada clase y con un toque las marcas como asistencia.

## Seguridad

- Nadie sin sesión puede leer tablas: el usuario solo accede a **sus propios datos** mediante funciones del servidor (`portal_ver`, `portal_reservar`, `portal_cancelar`).
- La clave `anon` de `config.js` es pública por diseño; nunca pongas la `service_role`.
- Si un enlace llega a quien no debe, genera uno nuevo desde la ficha.
- El plan gratuito de Supabase pausa el proyecto tras 7 días sin actividad; con usuarios entrando no ocurre. Descarga el respaldo JSON de vez en cuando.

## Nota sobre la versión 3 (clases automáticas, pedidos, eventos)
Las funciones nuevas (`generar_clases`, `festivos_co`, `portal_solicitar`, `portal_solicitud_cancelar`,
`portal_evento_responder` y las versiones actualizadas de `portal_ver`, `portal_reservar`, `_portal_sesiones`)
ya están aplicadas en la base de Supabase del proyecto ATHLETICX. Si algún día reconstruyes la base desde cero,
exporta sus definiciones desde Supabase (SQL Editor → `select pg_get_functiondef(oid) from pg_proc where proname like 'portal%'`)
porque `supabase/schema.sql` guarda solo la versión 2.
