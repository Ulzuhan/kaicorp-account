package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// Acceso describe el estado actual para la interfaz, sin la identidad de
// quien decidió. El historial nunca sustituye a la membresía al autorizar.
type Acceso struct {
	Miembro bool
	Estado  string
}

type Accesos struct {
	PorGrupo         map[string]Acceso
	TieneHerramienta bool
}

// ActivacionInmediata anticipa el tratamiento de la siguiente petición en la
// interfaz. SolicitarAcceso comprueba otra vez la decisión bajo bloqueo.
func (a Accesos) ActivacionInmediata(g Grupo) bool {
	estado := a.PorGrupo[g.Nombre]
	return g.Tipo == TipoGrupoHerramienta && !estado.Miembro && estado.Estado == "" && a.TieneHerramienta && g.Solicitable
}

// historialAcceso se consulta sólo en ausencia de membresía. En versiones
// anteriores, las concesiones directas podían retirarse sin una solicitud.
// Un consentimiento revocado del mismo usuario y cliente exige revisión, sin
// atribuir una decisión a un administrador ni crear un registro retrospectivo.
// El estado explícito de una solicitud posterior tiene siempre preferencia.
const historialAcceso = `coalesce(
 (select estado from account.solicitudes
  where user_id=$1 and grupo=g.nombre order by creada desc,id desc limit 1),
 case when g.tipo='herramienta' and g.solicitable and exists (
  select 1 from auth.oauth_consents c
  where c.user_id=$1 and c.client_id=g.cliente_id and c.revoked_at is not null
 ) then 'revisar' else '' end)`

// AccesosDe lee una foto coherente. El límite de 50 de la ficha administrativa
// no debe ocultar solicitudes pendientes ni confundir un rechazo con un alta.
func (s *Store) AccesosDe(ctx context.Context, userID string) (Accesos, error) {
	rows, err := s.pool.Query(ctx, `select g.nombre, g.tipo, m.user_id is not null,
  case when m.user_id is null then `+historialAcceso+` else 'activo' end
  from account.grupos g
  left join account.membresias m on m.user_id=$1 and m.grupo=g.nombre`, userID)
	if err != nil {
		return Accesos{}, err
	}
	defer rows.Close()
	out := Accesos{PorGrupo: map[string]Acceso{}}
	for rows.Next() {
		var nombre string
		var tipo TipoGrupo
		var a Acceso
		if err := rows.Scan(&nombre, &tipo, &a.Miembro, &a.Estado); err != nil {
			return Accesos{}, err
		}
		if a.Miembro {
			a.Estado = "activo"
			out.TieneHerramienta = out.TieneHerramienta || tipo == TipoGrupoHerramienta
		} else if a.Estado == "aprobada" || a.Estado == "automatica" {
			// En las versiones anteriores una baja eliminaba la membresía. No hay
			// que recrearla a partir de la aprobación histórica.
			a.Estado = "retirada"
		}
		out.PorGrupo[nombre] = a
	}
	return out, rows.Err()
}

// ResolverSolicitud exige la misma petición todavía pendiente y el mismo
// destino que se mostró al operador. El cambio de estado y la concesión se
// confirman juntos. Un segundo envío no produce permisos ni avisos.
func (a *AutoridadAdmin) ResolverSolicitud(ctx context.Context, x Solicitud, estado, por string) error {
	if estado != "aprobada" && estado != "rechazada" {
		return ErrNoExiste
	}
	if err := a.verificarObjetivo(ctx, x.UserID); err != nil {
		return err
	}
	tx, err := a.store.transaccionMembresias(ctx, x.UserID)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if estado == "aprobada" {
		var tipo TipoGrupo
		var solicitable bool
		if err := tx.QueryRow(ctx, `select tipo,solicitable from account.grupos where nombre=$1 for share`, x.Grupo).Scan(&tipo, &solicitable); err != nil {
			return err
		}
		if tipo != TipoGrupoHerramienta || x.Grupo == a.grupoAdmin || !solicitable {
			return ErrNoExiste
		}
	}
	if err := a.Verificar(ctx); err != nil {
		return err
	}
	var grupo string
	err = tx.QueryRow(ctx, `update account.solicitudes set estado=$4, resuelta=clock_timestamp(), por=$5
 where id=$1 and user_id=$2 and grupo=$3 and estado='pendiente' returning grupo`, x.ID, x.UserID, x.Grupo, estado, por).Scan(&grupo)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNoExiste
	}
	if err != nil {
		return err
	}
	if estado == "aprobada" {
		if err := a.Verificar(ctx); err != nil {
			return err
		}
		if err := concederTx(ctx, tx, x.UserID, grupo, por); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func concederTx(ctx context.Context, tx pgx.Tx, userID, grupo, por string) error {
	_, err := tx.Exec(ctx, `insert into account.membresias(user_id,grupo,por) values($1,$2,$3)
  on conflict(user_id,grupo) do nothing`, userID, grupo, por)
	return err
}

// Una revocación manual (también desde la CLI) invalida las decisiones
// pendientes. La retirada explícita se registra sólo al quitar una membresía
// de herramienta. Repetir la baja no agrega filas al historial.
// Se registra al responsable de la sesión web, igual que en las aprobaciones.
// Las operaciones sin actor web y las decisiones antiguas no se atribuyen.
func registrarRetirada(ctx context.Context, tx pgx.Tx, userID, grupo string, todas bool, por string) error {
	if _, err := tx.Exec(ctx, `update account.solicitudes set estado='retirada',resuelta=clock_timestamp(),por=coalesce(nullif($4,''),por)
   where user_id=$1 and ($3 or grupo=$2) and estado='pendiente'`, userID, grupo, todas, por); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `insert into account.solicitudes(user_id,grupo,estado,creada,resuelta,por)
   select m.user_id,m.grupo,'retirada',clock_timestamp(),clock_timestamp(),nullif($4,'')
   from account.membresias m join account.grupos g on g.nombre=m.grupo
   where m.user_id=$1 and ($3 or m.grupo=$2) and g.tipo='herramienta'`, userID, grupo, todas, por)
	return err
}
