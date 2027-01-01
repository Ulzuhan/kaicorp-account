package store

import (
	"context"
)

// SesionHerramientaActiva solo lee el estado confirmado. Cerrar sesiones y
// retirar el permiso ya dejan una huella durable en estas tablas. Desconectar
// mantiene el permiso, pero GoTrue quita las sesiones de ese cliente y
// volver a entrar requiere un consentimiento nuevo.
// Una sesión distinta de la misma persona nunca autoriza esta consulta.
func (s *Store) SesionHerramientaActiva(ctx context.Context, grupo, cliente, sujeto, sid string) (bool, error) {
	if sid == "" {
		return false, nil
	}
	var activa bool
	err := s.pool.QueryRow(ctx, `select exists (
      select 1 from account.grupos g
      join account.membresias m on m.grupo=g.nombre
      join auth.users u on u.id=m.user_id
      join auth.oauth_clients o on o.id=g.cliente_id
      join auth.sessions a on a.oauth_client_id=o.id and a.user_id=m.user_id
      left join account.cortes_credencial c on c.user_id=m.user_id
      where g.nombre=$1 and g.tipo='herramienta' and g.cliente_id=$2
        and m.user_id=$3 and u.deleted_at is null and o.deleted_at is null
        and u.email_confirmed_at is not null and (u.banned_until is null or u.banned_until<=now())
        and (a.not_after is null or a.not_after>now())
        and a.created_at >= to_timestamp(greatest(0,c.no_antes,c.sesiones_no_antes)+1)
        and a.created_at >= m.desde
        and a.id=$4::uuid
    )`, grupo, cliente, sujeto, sid).Scan(&activa)
	return activa, err
}
