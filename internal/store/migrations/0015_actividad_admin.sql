-- La cronología parte de las solicitudes existentes. Esta tabla complementa
-- solo las acciones nuevas que no tienen solicitud. No guarda mensajes,
-- direcciones, identificadores de sesión ni credenciales de proveedor.
create table account.actividad_admin (
    id uuid primary key default gen_random_uuid(),
    fecha timestamptz not null default clock_timestamp(),
    actor_id uuid,
    user_id uuid,
    grupo text not null default '',
    clase text not null check (clase in (
      'invited','granted','roleRemoved','blocked','unblocked','signedOut',
      'linkedOK','unlinkedOK','aviso','resent','reinvited')),
    -- Un aviso pertenece a una concesión concreta, nunca a la siguiente.
    desde timestamptz,
    intento timestamptz,
    estado text not null default '',
    -- Los reintentos pertenecen al destinatario. No dependen de que siga
    -- existiendo el administrador de la primera entrega.
    check ((clase='aviso') = (actor_id is null)),
    check ((clase in ('linkedOK','unlinkedOK')) = (user_id is null)),
    check ((clase='aviso' and desde is not null and estado in ('pendiente','enviando','enviado'))
        or (clase<>'aviso' and desde is null and estado=''))
);
create index actividad_admin_fecha on account.actividad_admin (fecha desc, id desc);
create index actividad_admin_persona on account.actividad_admin (user_id, fecha desc);
create unique index actividad_aviso_membresia on account.actividad_admin (user_id,grupo,desde)
    where clase='aviso';
-- Permisos de actividad de la app. El borrado forma parte de BorrarRastro.
grant select, insert, update (estado,intento), delete on account.actividad_admin to account;
