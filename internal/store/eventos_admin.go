package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// RegistrarActividad no decide permisos. Registra el efecto después de haberlo
// completado y bajo la misma autoridad que lo llevó a cabo.
func (a *AutoridadAdmin) RegistrarActividad(ctx context.Context, clase, persona, grupo string) error {
	if persona == "" {
		if err := a.Verificar(ctx); err != nil {
			return err
		}
	} else if err := a.verificarObjetivo(ctx, persona); err != nil {
		return err
	}
	_, err := a.store.pool.Exec(ctx, `insert into account.actividad_admin (actor_id,user_id,grupo,clase)
 values ($1,nullif($2,'')::uuid,$3,$4)`, a.actorID, persona, grupo, clase)
	return err
}

// GuardarAviso se utiliza solo cuando ha fallado el aviso de acceso. La
// membresía es la fuente de autoridad y el único origen de la fecha.
func (a *AutoridadAdmin) GuardarAviso(ctx context.Context, persona, grupo string) (string, error) {
	if err := a.verificarObjetivo(ctx, persona); err != nil {
		return "", err
	}
	var id string
	err := a.store.pool.QueryRow(ctx, `insert into account.actividad_admin(user_id,grupo,clase,desde,estado)
 select m.user_id,m.grupo,'aviso',m.desde,'pendiente'
 from account.membresias m join account.grupos g on g.nombre=m.grupo
 where m.user_id=$1 and m.grupo=$2 and g.tipo='herramienta' and g.url<>''
 on conflict do nothing returning id::text`, persona, grupo).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNoExiste
	}
	return id, err
}

type AvisoAcceso struct {
	ID, UserID, Grupo, Nombre string
}

const avisoVigente = `
 m.user_id=a.user_id and m.grupo=a.grupo and m.desde=a.desde
 and u.id=m.user_id and u.deleted_at is null and u.email_confirmed_at is not null
 and (u.banned_until is null or u.banned_until<=now())
 and g.nombre=m.grupo and g.tipo='herramienta' and g.url<>'' and a.clase='aviso'
 and (a.estado='pendiente' or (a.estado='enviando' and a.intento<now()-interval '10 minutes'))`

// ReservarAviso reclama un solo intento. Otro administrador no puede enviar
// el mismo aviso mientras se entrega ni cuando se ha completado. La reserva
// caduca si el proceso muere entre el SMTP y la persistencia del resultado.
func (a *AutoridadAdmin) ReservarAviso(ctx context.Context, persona, id string) (string, error) {
	if err := a.verificarObjetivo(ctx, persona); err != nil {
		return "", err
	}
	var grupo string
	err := a.store.pool.QueryRow(ctx, `update account.actividad_admin a set estado='enviando', intento=clock_timestamp()
 from account.membresias m, auth.users u, account.grupos g
 where a.user_id=$1 and a.id=$2 and `+avisoVigente+` returning a.grupo`, persona, id).Scan(&grupo)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNoExiste
	}
	return grupo, err
}

func (a *AutoridadAdmin) FinalizarAviso(ctx context.Context, persona, id string, enviado bool) error {
	// Ya se efectuó la llamada remota. La cancelación del navegador no puede
	// deshacer un envío ni convertirlo en un nuevo intento automático.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := a.verificarObjetivo(ctx, persona); err != nil {
		return err
	}
	estado := "pendiente"
	if enviado {
		estado = "enviado"
	}
	tag, err := a.store.pool.Exec(ctx, `update account.actividad_admin set estado=$3 where user_id=$1 and id=$2 and clase='aviso' and estado='enviando'`, persona, id, estado)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrNoExiste
	}
	return err
}

// CambiarCliente comprueba el vínculo visto en pantalla bajo el bloqueo de
// vínculos. La CLI conserva la operación explícita sin valor anterior.
func (a *AutoridadAdmin) CambiarCliente(ctx context.Context, grupo, anterior, cliente string) error {
	if err := a.Verificar(ctx); err != nil {
		return err
	}
	return a.store.cambiarCliente(ctx, grupo, cliente, &anterior)
}

// ConcederDesdePanel no sustituye la revisión de una solicitud en cola.
// Un segundo envío ni crea otro evento ni vuelve a notificar al destinatario.
func (a *AutoridadAdmin) ConcederDesdePanel(ctx context.Context, user, grupo, por string) error {
	if a.EsActor(ctx, user) {
		return ErrAutoconcesionAdmin
	}
	if err := a.verificarObjetivo(ctx, user); err != nil {
		return err
	}
	tx, err := a.store.transaccionMembresias(ctx, user)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var valido bool
	err = tx.QueryRow(ctx, `select (g.tipo='rol' or g.cliente_id is not null)
 and exists(select 1 from auth.users u where u.id=$1 and u.deleted_at is null and u.email_confirmed_at is not null and (u.banned_until is null or u.banned_until<=now()))
 and not exists(select 1 from account.solicitudes s where s.user_id=$1 and s.grupo=$2 and s.estado='pendiente')
 from account.grupos g where g.nombre=$2 for share`, user, grupo).Scan(&valido)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNoExiste
	}
	if err != nil {
		return err
	}
	if !valido {
		return ErrNoExiste
	}
	if err := a.Verificar(ctx); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `insert into account.membresias(user_id,grupo,por) values($1,$2,$3) on conflict do nothing`, user, grupo, por)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrNoExiste
	}
	if _, err = tx.Exec(ctx, `insert into account.actividad_admin(actor_id,user_id,grupo,clase) values($1,$2,$3,'granted')`, a.actorID, user, grupo); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// OrdenarInvitacion impide que dos administradores inviten a la vez la
// misma dirección y mezclen permisos antes de conocer el id del proveedor.
// La conexión de autoridad libera este bloqueo al cerrar la primera fase.
func (a *AutoridadAdmin) OrdenarInvitacion(ctx context.Context, email string) error {
	if err := a.Verificar(ctx); err != nil {
		return err
	}
	_, err := a.bloqueo.conn.Exec(ctx, `select pg_advisory_lock(hashtextextended(lower($1),730042))`, email)
	return err
}
