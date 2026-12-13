-- Desde 0.10.0 el selector de apps, el pie y los orígenes CORS con credenciales
-- de /api/session salen de account.grupos.url. Con `update` sobre toda la tabla,
-- el rol de la app podía cambiar esa url (o el título, el tipo o si se puede
-- pedir) y abrir `/api/session` con credenciales a un dominio ajeno.
--
-- La app solo escribe `cliente_id`, al vincular un cliente OAuth a su grupo
-- (Store.Vincular). El resto del catálogo lo carga una persona con el rol dueño.
--
-- 1. `account` pasa de `update` en toda la tabla a `update (cliente_id)`.
-- 2. `url` vacía (los roles, sin app) o `https://<nombre>.kaicorplabs.com`, sin
--    puerto, ruta, consulta ni usuario: así un origen CORS solo puede ser nuestro.
revoke update on account.grupos from account;
grant update (cliente_id) on account.grupos to account;

alter table account.grupos add constraint grupos_url_propia check (
  url = '' or url ~ '^https://([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+kaicorplabs\.com$'
);
