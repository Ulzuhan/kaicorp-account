-- Primera instalación, después de `account migrar` y antes de arrancar el servidor.
-- Sustituye las herramientas ficticias por las tuyas y usa solo orígenes de confianza.
-- La migración 0013 exige HTTPS en un subdominio de kaicorplabs.com, sin puerto,
-- ruta ni barra final. El rol administrador no lleva URL y debe coincidir con
-- ACCOUNT_ADMIN_GROUP (por defecto, account-admin). Nunca puede ser solicitable.
--
--   psql -X -v ON_ERROR_STOP=1 -U account_migrator -d postgres -f db/grupos.example.sql
--
-- Al repetir la carga se conservan los grupos existentes. Para una actualización,
-- revisa sus tipos y sus permisos con el SQL propio de la instalación. Vincula
-- los clientes OAuth después desde /admin o con `account vincular`.
insert into account.grupos (nombre, titulo, descripcion, url, tipo, solicitable, orden) values
  ('files', 'Files', 'Share files with links that expire.', 'https://ensayo-files.kaicorplabs.com', 'herramienta', true, 10),
  ('notes', 'Notes', 'Notes for the team.', 'https://ensayo-notes.kaicorplabs.com', 'herramienta', true, 20),
  ('account-admin', 'Account administration', 'Approve requests and manage memberships.', '', 'rol', false, 90)
on conflict (nombre) do nothing;
