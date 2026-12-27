package store

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// ConsultaAdmin solo contiene filtros. El actor y su grupo se obtienen de la
// sesión y la configuración del servidor, nunca de la URL.
type ConsultaAdmin struct {
	Vista, Persona, Pestana, Buscar, Grupo, Estado, Motivo, Orden, Seleccion, Resuelta string
	Pagina                                                                             int
}

type PersonaPanel struct {
	Usuario
	Estado   string
	Permisos []Membresia
	Sesiones int
}

type GrupoPanel struct {
	Grupo
	Cuenta int
}

type SolicitudPanel struct {
	Solicitud
	Nombre, Motivo string
	Anterior       *time.Time
}

type CambioAdmin struct {
	Clase, UserID, Nombre, Email, Grupo, Por string
	Fecha                                    time.Time
}

type PanelAdmin struct {
	Grupos                                              []GrupoPanel
	Clientes                                            []Cliente
	Personas                                            []PersonaPanel
	Persona                                             *PersonaPanel
	Solicitudes, PendientesPersona                      []SolicitudPanel
	Resuelta                                            *SolicitudPanel
	Cambios                                             []CambioAdmin
	Avisos                                              []AvisoAcceso
	Cuentas, Activas, Invitadas, Pendientes, Revisiones int
	Altas                                               [14]int
	Total, Pagina, Paginas                              int
}

const porPagina = 8

func (d *PanelAdmin) paginar(n int) int {
	d.Paginas = max(1, (d.Total+porPagina-1)/porPagina)
	d.Pagina = min(d.Paginas, max(1, n))
	return (d.Pagina - 1) * porPagina
}

// LeerPanel toma una única fotografía de solo lectura para que el contador,
// la selección y los permisos correspondan al mismo instante. Una decisión
// posterior siempre volverá a pasar por AutoridadAdmin.
func (s *Store) LeerPanel(ctx context.Context, actor, grupoAdmin string, f ConsultaAdmin) (*PanelAdmin, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var admin bool
	if err := tx.QueryRow(ctx, `select exists(select 1 from account.membresias where user_id=$1 and grupo=$2)`, actor, grupoAdmin).Scan(&admin); err != nil {
		return nil, err
	}
	if !admin {
		return nil, ErrAdministradorRevocado
	}
	d := new(PanelAdmin)
	if err := d.catalogo(ctx, tx, f.Vista == "tools"); err != nil {
		return nil, err
	}
	if err := tx.QueryRow(ctx, `select count(*) from account.solicitudes s join auth.users u on u.id=s.user_id
   where s.estado='pendiente' and u.deleted_at is null`).Scan(&d.Pendientes); err != nil {
		return nil, err
	}
	switch f.Vista {
	case "home":
		if err = d.resumen(ctx, tx); err == nil {
			err = d.solicitudes(ctx, tx, f)
		}
		if err == nil {
			err = d.actividad(ctx, tx, f)
		}
		if err == nil {
			err = d.avisos(ctx, tx, "")
		}
	case "people":
		err = d.directorio(ctx, tx, grupoAdmin, f)
	case "profile":
		err = d.ficha(ctx, tx, f.Persona)
		if err == nil {
			err = d.solicitudes(ctx, tx, f)
		}
		if err == nil && f.Pestana == "history" {
			err = d.actividad(ctx, tx, f)
		}
		if err == nil {
			err = d.avisos(ctx, tx, f.Persona)
		}
	case "requests":
		err = d.solicitudes(ctx, tx, f)
		if err == nil && d.Resuelta != nil {
			err = d.avisos(ctx, tx, d.Resuelta.UserID)
		}
	case "activity":
		err = d.actividad(ctx, tx, f)
	}
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return d, nil
}

func (d *PanelAdmin) catalogo(ctx context.Context, tx pgx.Tx, conClientes bool) error {
	rows, err := tx.Query(ctx, `select `+grupoCols+`, (select count(*) from account.membresias m where m.grupo=g.nombre)
 from account.grupos g order by orden,nombre`)
	if err != nil {
		return err
	}
	d.Grupos, err = pgx.CollectRows(rows, pgx.RowToStructByPos[GrupoPanel])
	if err != nil || !conClientes {
		return err
	}
	rows, err = tx.Query(ctx, `select id::text,coalesce(client_name,''),coalesce(client_uri,'')
 from auth.oauth_clients where deleted_at is null order by client_name,id`)
	if err != nil {
		return err
	}
	d.Clientes, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Cliente])
	return err
}

const estadoPersona = `case when u.banned_until>now() then 'blocked' when u.email_confirmed_at is not null then 'active'
 when u.invited_at is not null then 'invited' else 'unconfirmed' end`

func (d *PanelAdmin) resumen(ctx context.Context, tx pgx.Tx) error {
	if err := tx.QueryRow(ctx, `select count(*), count(*) filter(where estado='active'), count(*) filter(where estado='invited')
 from (select `+estadoPersona+` as estado from auth.users u where u.deleted_at is null) cuentas`).Scan(&d.Cuentas, &d.Activas, &d.Invitadas); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `select (now() at time zone 'UTC')::date-(created_at at time zone 'UTC')::date,count(*)
 from auth.users where deleted_at is null and created_at>=now()-interval '14 days' group by 1`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var dias, n int
		if err := rows.Scan(&dias, &n); err != nil {
			return err
		}
		if dias >= 0 && dias < len(d.Altas) {
			d.Altas[len(d.Altas)-1-dias] = n
		}
	}
	return rows.Err()
}

// La búsqueda no interpreta % ni _ como comodines y no exige la extensión
// unaccent. Se incluyen mayúsculas acentuadas aun en instalaciones con LC_CTYPE=C.
func sinTildes(expr string) string {
	return "lower(translate(" + expr + ",'ÀÁÂÃÄÅÈÉÊËÌÍÎÏÒÓÔÕÖÙÚÛÜÑÇàáâãäåèéêëìíîïòóôõöùúûüñç','aaaaaaeeeeiiiiooooouuuuncaaaaaaeeeeiiiiooooouuuunc'))"
}

const nombreAdmin = `coalesce(u.raw_user_meta_data->>'name','')`
const correoAdmin = `coalesce(u.email,'')`

func buscaPersona(otra string) string {
	return "($1::text='' or strpos(" + sinTildes(nombreAdmin+"||' '||"+correoAdmin+otra) + "," + sinTildes("$1") + ")>0)"
}

func (d *PanelAdmin) directorio(ctx context.Context, tx pgx.Tx, admin string, f ConsultaAdmin) error {
	where := buscaPersona("") + `
 and ($2='' or exists(select 1 from account.membresias m where m.user_id=u.id and m.grupo=$2))
 and ($3='' or ` + estadoPersona + `=$3 or ($3='admins' and exists(select 1 from account.membresias m where m.user_id=u.id and m.grupo=$4)))`
	args := []any{f.Buscar, f.Grupo, f.Estado, admin}
	if err := tx.QueryRow(ctx, `select count(*),count(*) filter(where `+where+`) from auth.users u where u.deleted_at is null`, args...).Scan(&d.Cuentas, &d.Total); err != nil {
		return err
	}
	orden := "u.created_at desc,u.id"
	if f.Orden == "az" {
		orden = sinTildes("coalesce(nullif(trim("+nombreAdmin+"),''),u.email)") + ",u.id"
	}
	if f.Orden == "latest" {
		orden = "u.last_sign_in_at desc nulls last,u.id"
	}
	rows, err := tx.Query(ctx, usuarioSelect+" where u.deleted_at is null and "+where+" order by "+orden+" limit $5 offset $6", append(args, porPagina, d.paginar(f.Pagina))...)
	if err != nil {
		return err
	}
	us, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Usuario])
	if err != nil || len(us) == 0 {
		return err
	}
	ids := make([]string, 0, len(us))
	for _, u := range us {
		ids = append(ids, u.ID)
		d.Personas = append(d.Personas, PersonaPanel{Usuario: u, Estado: estadoDe(u)})
	}
	return d.permisos(ctx, tx, ids)
}

func estadoDe(u Usuario) string {
	switch {
	case u.Bloqueada:
		return "blocked"
	case u.Confirmada:
		return "active"
	case u.Invitada != nil:
		return "invited"
	default:
		return "unconfirmed"
	}
}
func (d *PanelAdmin) permisos(ctx context.Context, tx pgx.Tx, ids []string) error {
	rows, err := tx.Query(ctx, `select m.user_id::text,m.grupo,m.desde,m.por from account.membresias m
 join account.grupos g on g.nombre=m.grupo where m.user_id=any($1::text[]::uuid[]) order by g.orden,m.grupo`, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	destinos := map[string]*PersonaPanel{}
	for i := range d.Personas {
		destinos[d.Personas[i].ID] = &d.Personas[i]
	}
	if d.Persona != nil {
		destinos[d.Persona.ID] = d.Persona
	}
	for rows.Next() {
		var m Membresia
		if err := rows.Scan(&m.UserID, &m.Grupo, &m.Desde, &m.Por); err != nil {
			return err
		}
		if u := destinos[m.UserID]; u != nil {
			u.Permisos = append(u.Permisos, m)
		}
	}
	return rows.Err()
}

func (d *PanelAdmin) ficha(ctx context.Context, tx pgx.Tx, id string) error {
	u, err := scanUsuario(tx.QueryRow(ctx, usuarioSelect+` where u.id=$1 and u.deleted_at is null`, id))
	if err != nil {
		return err
	}
	d.Persona = &PersonaPanel{Usuario: *u, Estado: estadoDe(*u)}
	if err := tx.QueryRow(ctx, `select count(*) from account.sesiones where user_id=$1 and expira>now()`, id).Scan(&d.Persona.Sesiones); err != nil {
		return err
	}
	return d.permisos(ctx, tx, []string{u.ID})
}

// El estado pendiente no oculta la última decisión anterior. El motivo
// "legacy" solo describe un indicio del mismo cliente, sin atribuir la baja.
const origenPeticion = `
 from account.solicitudes s
 join auth.users u on u.id=s.user_id and u.deleted_at is null
 join account.grupos g on g.nombre=s.grupo
 left join lateral (
  select h.estado,h.resuelta from account.solicitudes h where h.user_id=s.user_id and h.grupo=s.grupo
  and h.estado<>'pendiente' and (h.creada,h.id)<(s.creada,s.id)
  order by h.creada desc,h.id desc limit 1
 ) anterior on s.estado='pendiente'
 cross join lateral (select case
  when s.estado<>'pendiente' then ''
  when anterior.estado='rechazada' then 'rejected'
  when anterior.estado='retirada' then 'withdrawn'
  when anterior.estado in ('aprobada','automatica') then 'prior'
  when exists(select 1 from auth.oauth_consents c where c.user_id=s.user_id and c.client_id=g.cliente_id and c.revoked_at is not null) then 'legacy'
  when exists(select 1 from account.membresias m join account.grupos x on x.nombre=m.grupo where m.user_id=s.user_id and x.tipo='herramienta') then 'review'
  else 'first' end as motivo) r `

const camposPeticion = solicitudCols + `,` + nombreAdmin + `,r.motivo,anterior.resuelta`

func leerPeticiones(ctx context.Context, tx pgx.Tx, filtro string, args ...any) ([]SolicitudPanel, error) {
	rows, err := tx.Query(ctx, "select "+camposPeticion+origenPeticion+filtro, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[SolicitudPanel])
}

func (d *PanelAdmin) solicitudes(ctx context.Context, tx pgx.Tx, f ConsultaAdmin) error {
	var err error
	if f.Vista == "home" {
		if err = tx.QueryRow(ctx, `select count(*)`+origenPeticion+` where s.estado='pendiente' and r.motivo<>'first'`).Scan(&d.Revisiones); err != nil {
			return err
		}
		d.Solicitudes, err = leerPeticiones(ctx, tx, ` where s.estado='pendiente' order by s.creada,s.id limit 5`)
		return err
	}
	if f.Vista == "profile" {
		d.PendientesPersona, err = leerPeticiones(ctx, tx, ` where s.user_id=$1 and s.estado='pendiente' order by s.creada,s.id`, f.Persona)
		if err != nil || f.Pestana != "history" {
			return err
		}
		// La búsqueda y los filtros de procedencia se conservan para la vuelta,
		// pero no recortan el historial completo de esta persona.
		f.Buscar, f.Grupo, f.Estado = "", "", ""
	}
	where := ` where ` + buscaPersona("||' '||g.titulo") + ` and ($2='' or s.grupo=$2) `
	args := []any{f.Buscar, f.Grupo}
	orden := "s.creada,s.id"
	if f.Pestana == "history" {
		where += ` and s.estado<>'pendiente' and ($3='' or s.estado=$3) and ($4='' or s.user_id=nullif($4,'')::uuid)`
		args = append(args, f.Estado, f.Persona)
		orden = "s.resuelta desc nulls last,s.id desc"
	} else {
		where += ` and s.estado='pendiente' and ($3='' or ($3='first' and r.motivo='first') or ($3='again' and r.motivo<>'first'))`
		args = append(args, f.Motivo)
		if f.Resuelta != "" {
			xs, e := leerPeticiones(ctx, tx, ` where s.id=$1 and s.estado<>'pendiente'`, f.Resuelta)
			if e != nil {
				return e
			}
			if len(xs) > 0 {
				d.Resuelta = &xs[0]
			}
		}
	}
	if err = tx.QueryRow(ctx, "select count(*)"+origenPeticion+where, args...).Scan(&d.Total); err != nil {
		return err
	}
	if f.Seleccion != "" && f.Pestana != "history" {
		// Una petición abierta desde otra página puede estar fuera de las ocho primeras.
		var posicion int
		err = tx.QueryRow(ctx, "select n from (select s.id,row_number() over(order by s.creada,s.id) n"+origenPeticion+where+") cola where id=$4", append(args, f.Seleccion)...).Scan(&posicion)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if posicion > 0 {
			f.Pagina = (posicion-1)/porPagina + 1
		}
	}
	where += " order by " + orden + " limit " + strconv.Itoa(porPagina) + " offset $" + strconv.Itoa(len(args)+1)
	d.Solicitudes, err = leerPeticiones(ctx, tx, where, append(args, d.paginar(f.Pagina))...)
	if err != nil {
		return err
	}
	if f.Vista == "requests" && f.Pestana != "history" && len(d.Solicitudes) > 0 {
		if f.Seleccion == "" {
			return d.ficha(ctx, tx, d.Solicitudes[0].UserID)
		}
		for _, x := range d.Solicitudes {
			if x.ID == f.Seleccion {
				return d.ficha(ctx, tx, x.UserID)
			}
		}
	}
	return nil
}

// La actividad reúne hechos fechados. Los datos anteriores sin fecha de
// resolución no se presentan como si hubieran ocurrido hoy. Tampoco se
// deducen responsables a partir de los permisos actuales.
const hechosAdmin = `
 select a.id,a.clase,a.user_id,a.grupo,coalesce(actor.email,'') as por,a.fecha
 from account.actividad_admin a left join auth.users actor on actor.id=a.actor_id and actor.deleted_at is null
 where a.clase<>'aviso'
 union all
 select u.id,'invited',u.id,'','',u.invited_at from auth.users u
 where u.invited_at is not null and u.deleted_at is null and not exists (
   select 1 from account.actividad_admin a where a.user_id=u.id and a.clase in ('invited','reinvited'))
`
const decisionesAdmin = ` union all
 select s.id,s.estado,s.user_id,s.grupo,coalesce(s.por,''),s.resuelta
 from account.solicitudes s where s.estado<>'pendiente' and s.resuelta is not null
`

func (d *PanelAdmin) actividad(ctx context.Context, tx pgx.Tx, f ConsultaAdmin) error {
	hechos := hechosAdmin
	if f.Vista != "profile" {
		hechos += decisionesAdmin
	}
	base := " from (" + hechos + `) h left join auth.users u on u.id=h.user_id
 where (h.user_id is null or (u.id is not null and u.deleted_at is null))
 and ($1='' or h.user_id=nullif($1,'')::uuid) `
	limite, desplazamiento := 5, 0
	if f.Vista == "profile" {
		limite = porPagina
	} else if f.Vista == "activity" {
		if err := tx.QueryRow(ctx, "select count(*)"+base, f.Persona).Scan(&d.Total); err != nil {
			return err
		}
		limite, desplazamiento = porPagina, d.paginar(f.Pagina)
	}
	rows, err := tx.Query(ctx, `select h.clase,coalesce(h.user_id::text,''),`+nombreAdmin+","+correoAdmin+`,h.grupo,h.por,h.fecha`+base+` order by h.fecha desc,h.id desc limit $2 offset $3`, f.Persona, limite, desplazamiento)
	if err != nil {
		return err
	}
	d.Cambios, err = pgx.CollectRows(rows, pgx.RowToStructByPos[CambioAdmin])
	return err
}

func (d *PanelAdmin) avisos(ctx context.Context, tx pgx.Tx, persona string) error {
	rows, err := tx.Query(ctx, `select a.id::text,a.user_id::text,a.grupo,coalesce(nullif(trim(u.raw_user_meta_data->>'name'),''),u.email,'')
 from account.actividad_admin a, account.membresias m, auth.users u, account.grupos g
 where `+avisoVigente+` and ($1='' or a.user_id=nullif($1,'')::uuid)
 order by a.fecha,a.id limit case when $1='' then 5 end`, persona)
	if err != nil {
		return err
	}
	d.Avisos, err = pgx.CollectRows(rows, pgx.RowToStructByPos[AvisoAcceso])
	return err
}
