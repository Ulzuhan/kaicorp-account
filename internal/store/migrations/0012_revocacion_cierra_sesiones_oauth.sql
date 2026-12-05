-- GoTrue no consulta auth.oauth_consents al renovar un refresh token. Hasta
-- ahora el corte dependía de la guarda account_valida_sesiones_oauth, que
-- rechaza el UPDATE de auth.sessions con 42501: GoTrue lo devuelve como 500,
-- la sesión se queda y, si la membresía vuelve, el mismo refresh token revive.
--
-- Desde aquí, revocar una membresía borra en la misma transacción las
-- sesiones OAuth de esa persona para el cliente del grupo, como hace el propio
-- GoTrue al revocar un grant (DELETE FROM sessions WHERE user_id AND
-- oauth_client_id). Sus refresh tokens se van con ellas
-- (refresh_tokens_session_id_fkey es ON DELETE CASCADE) y la siguiente
-- renovación recibe 400 refresh_token_not_found. Con la misma frontera que la
-- guarda, caen también las de clientes retirados que la persona ya no puede
-- usar. Las sesiones sin cliente OAuth (el login web) no se tocan.
--
-- Store.Revocar ya las borra antes de tocar la membresía, en el orden de
-- bloqueos de una renovación de GoTrue (sesión, luego estado). Este trigger
-- cubre el resto: RevocarTodo, BorrarRastro, un DELETE a mano y lo que se haya
-- creado entre medias.
--
-- El trigger corre con el rol que borra la membresía, `account` en runtime.
-- Usa el DELETE y la política account_cierra_sesiones que db/bootstrap.sql ya
-- concede para cerrar sesiones del proveedor: no añade permisos. Si faltan,
-- la migración se detiene. Sin el permiso fallaría cada revocación y, con RLS
-- activo y sin la política, el DELETE no vería filas y no borraría nada.
do $$
declare
  sesiones oid;
  rls boolean;
begin
  -- Por catálogo y no con 'auth.sessions'::regclass: account_migrator no
  -- tiene USAGE sobre el esquema auth y no puede resolver el nombre.
  select c.oid, c.relrowsecurity into sesiones, rls
    from pg_catalog.pg_class c
    join pg_catalog.pg_namespace n on n.oid=c.relnamespace
   where n.nspname='auth' and c.relname='sessions';
  if sesiones is null then
    raise exception 'missing auth.sessions';
  end if;
  if not (pg_catalog.has_table_privilege('account', sesiones, 'SELECT')
          and pg_catalog.has_table_privilege('account', sesiones, 'DELETE')) then
    raise exception 'reapply db/bootstrap.sql: account cannot close provider sessions';
  end if;
  if rls and (select count(*) from pg_catalog.pg_policy where polrelid=sesiones
      and polname in ('account_lee_sesiones','account_cierra_sesiones')) <> 2 then
    raise exception 'reapply db/bootstrap.sql: missing provider session policies';
  end if;
end $$;

create or replace function account.revoca_consentimiento()
returns trigger language plpgsql set search_path = '' as $$
begin
  -- En la misma transacción que el DELETE: un error conserva la membresía.
  update auth.oauth_consents set revoked_at=pg_catalog.now()
    where user_id=old.user_id and revoked_at is null
    and client_id in (select cliente_id from account.grupos where nombre=old.grupo);
  -- El cliente del grupo y, como en account_valida_sesiones_oauth, cualquier
  -- cliente retirado que no esté vinculado a un grupo de esta persona.
  delete from auth.sessions s
    where s.user_id=old.user_id and s.oauth_client_id is not null and (
      s.oauth_client_id in (select g.cliente_id from account.grupos g where g.nombre=old.grupo)
      or (
        exists (select 1 from account.clientes_anteriores a where a.cliente_id=s.oauth_client_id)
        and not exists (
          select 1 from account.grupos g join account.membresias m on m.grupo=g.nombre
          where g.cliente_id=s.oauth_client_id and m.user_id=s.user_id
        )
      )
    );
  return old;
end;
$$;
revoke execute on function account.revoca_consentimiento() from public;
