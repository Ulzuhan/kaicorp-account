-- Historial de decisiones por herramienta. «retirada» se diferencia de una
-- solicitud rechazada y de la desconexión OAuth voluntaria. No se reescribe
-- ninguna decisión, sesión o membresía anterior ni se amplían permisos.
alter table account.solicitudes
  drop constraint solicitudes_estado_check,
  add constraint solicitudes_estado_check check
    (estado in ('pendiente', 'aprobada', 'rechazada', 'automatica', 'retirada'));

create index solicitudes_ultima_herramienta
  on account.solicitudes (user_id, grupo, creada desc, id desc);
