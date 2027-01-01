package web

import (
	"fmt"
	"hash/fnv"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Ulzuhan/kaicorp-account/internal/store"
)

// Panel es la vista por petición. Las plantillas reciben únicamente datos
// públicos para el administrador y no identificadores ni tokens de sesión.
type Panel struct {
	Email                                                                    string
	Picked                                                                   []string
	Q                                                                        url.Values
	Lang, Screen, Tab, Role, Tool, Search, Reason                            string
	Op, Notice, Err, CSRF                                                    string
	Actor, Admin, Owner                                                      string
	Subject                                                                  *personaAdmin
	Focus, Resolved                                                          *peticionAdmin
	App                                                                      *productoAdmin
	Apps, Roles                                                              []*productoAdmin
	Items, Pending                                                           []*peticionAdmin
	People                                                                   []*personaAdmin
	Log                                                                      []cambioAdmin
	Active, Linked, Invited, Repeat, Total, PageNo, Pages, Waiting, Accounts int
	PendingMail                                                              *store.AvisoAcceso
	Notices                                                                  []store.AvisoAcceso
	Clients                                                                  []store.Cliente
	Altas                                                                    [14]int
	productos                                                                map[string]*productoAdmin
}

type productoAdmin struct {
	ID, Name, Icon, Client, ClientName string
	Count                              int
	Role, Requestable                  bool
}
type personaAdmin struct {
	ID, Name, Email, Color, Initials, State string
	Created, Last, Invited                  time.Time
	Tools, Roles                            []permisoAdmin
	Sessions                                int
	Self, Admin                             bool
}
type permisoAdmin struct {
	Product, By string
	At          time.Time
}
type peticionAdmin struct {
	ID, Who, Tool, Status, By, Reason string
	When, Decided, Previous           time.Time
	User                              *personaAdmin
}
type cambioAdmin struct {
	Kind, Who, Name, Tool, By string
	At                        time.Time
}

func horaAdmin(h *time.Time) time.Time {
	if h == nil {
		return time.Time{}
	}
	return h.UTC()
}
func (p *Panel) identidad(id, nombre, correo string) *personaAdmin {
	nombre = strings.TrimSpace(nombre)
	if nombre == "" {
		nombre, _, _ = strings.Cut(correo, "@")
	}
	if nombre == "" {
		nombre = p.T("unknown")
	}
	ns := strings.Fields(nombre)
	ini := catalogos[p.Lang].Inicial(nombre)
	if len(ns) > 1 {
		ini += catalogos[p.Lang].Inicial(ns[len(ns)-1])
	}
	paleta := []string{"blue", "pink", "mint", "gold", "lilac", "teal", "orange", "indigo"}
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	return &personaAdmin{ID: id, Name: nombre, Email: correo, Initials: ini, Color: paleta[int(h.Sum32()%uint32(len(paleta)))], Self: id == p.Actor}
}
func (p *Panel) persona(u store.PersonaPanel) *personaAdmin {
	v := p.identidad(u.ID, u.Nombre, u.Email)
	v.Created, v.Last, v.State, v.Sessions, v.Invited = u.Creada.UTC(), horaAdmin(u.UltimaEntr), u.Estado, u.Sesiones, horaAdmin(u.Invitada)
	for _, m := range u.Permisos {
		if m.Grupo == p.Admin {
			v.Admin = true
		}
		acceso := permisoAdmin{Product: m.Grupo, By: m.Por, At: m.Desde.UTC()}
		if p.Product(m.Grupo).Role {
			v.Roles = append(v.Roles, acceso)
		} else {
			v.Tools = append(v.Tools, acceso)
		}
	}
	return v
}
func (u *personaAdmin) Has(id string) bool {
	tiene := func(a permisoAdmin) bool { return a.Product == id }
	return slices.ContainsFunc(u.Tools, tiene) || slices.ContainsFunc(u.Roles, tiene)
}
func (u *personaAdmin) First() []permisoAdmin { return u.Tools[:min(4, len(u.Tools))] }
func (u *personaAdmin) More() int             { return max(0, len(u.Tools)-4) }
func (u *personaAdmin) Desde(id string) string {
	for _, lista := range [][]permisoAdmin{u.Tools, u.Roles} {
		for _, acceso := range lista {
			if acceso.Product == id {
				return acceso.At.Format(time.RFC3339Nano)
			}
		}
	}
	return ""
}

func estadoSolicitud(estado string) string {
	switch estado {
	case "pendiente":
		return "pending"
	case "aprobada":
		return "approved"
	case "rechazada":
		return "rejected"
	case "automatica":
		return "auto"
	case "retirada":
		return "withdrawn"
	}
	return estado
}
func (p *Panel) peticion(x store.SolicitudPanel) *peticionAdmin {
	return &peticionAdmin{ID: x.ID, Who: x.UserID, Tool: x.Grupo, Status: estadoSolicitud(x.Estado), By: x.Por, Reason: x.Motivo, When: x.Creada.UTC(), Decided: horaAdmin(x.Resuelta), Previous: horaAdmin(x.Anterior), User: p.identidad(x.UserID, x.Nombre, x.Email)}
}

func NuevoPanel(d *store.PanelAdmin, q url.Values, actor, correo, admin, aviso, fallo string) *Panel {
	p := &Panel{Q: q, Lang: q.Get("lang"), Screen: q.Get("screen"), Tab: q.Get("tab"), Role: q.Get("status"), Tool: q.Get("tool"), Search: q.Get("q"), Reason: q.Get("reason"), Op: q.Get("op"), Actor: actor, Owner: correo, Admin: admin, Notice: aviso, Err: fallo,
		Total: d.Total, PageNo: d.Pagina, Pages: d.Paginas, Active: d.Activas, Invited: d.Invitadas, Repeat: d.Revisiones, Accounts: d.Cuentas, Waiting: d.Pendientes, Altas: d.Altas, Notices: d.Avisos, productos: map[string]*productoAdmin{}}
	if d.Paginas > 0 {
		if d.Pagina > 1 {
			q.Set("page", strconv.Itoa(d.Pagina))
		} else {
			q.Del("page")
		}
	}
	clientes := map[string]string{}
	for _, c := range d.Clientes {
		clientes[c.ID] = nombreCliente(c)
	}
	usados := map[string]bool{}
	for _, g := range d.Grupos {
		a := &productoAdmin{ID: g.Nombre, Name: g.Titulo, Role: g.Tipo == store.TipoGrupoRol, Icon: SlugPublico(g.Nombre), Count: g.Cuenta, Client: g.ClienteID, ClientName: clientes[g.ClienteID], Requestable: g.Solicitable}
		if a.Icon == "" {
			a.Icon = catalogos[p.Lang].App(g.Nombre)
		}
		if a.Name == "" {
			a.Name = g.Nombre
		}
		if a.Role {
			if g.Nombre == admin {
				a.Name = p.T("roleName", "Account")
			}
			p.Roles = append(p.Roles, a)
		} else {
			if a.Client != "" {
				usados[a.Client] = true
				if a.ClientName == "" {
					a.ClientName = a.Client
				}
				p.Linked++
			}
			p.Apps = append(p.Apps, a)
		}
		p.productos[g.Nombre] = a
	}
	p.App = p.productos[q.Get("target")]
	for _, c := range d.Clientes {
		if !usados[c.ID] || p.App != nil && p.App.Client == c.ID {
			c.Nombre = nombreCliente(c)
			p.Clients = append(p.Clients, c)
		}
	}
	for _, u := range d.Personas {
		p.People = append(p.People, p.persona(u))
	}
	if d.Persona != nil {
		p.Subject = p.persona(*d.Persona)
	}
	for _, x := range d.PendientesPersona {
		p.Pending = append(p.Pending, p.peticion(x))
	}
	for _, c := range d.Cambios {
		p.Log = append(p.Log, cambioAdmin{Kind: estadoSolicitud(c.Clase), Who: c.UserID, Name: p.identidad(c.UserID, c.Nombre, c.Email).Name, Tool: c.Grupo, By: c.Por, At: c.Fecha.UTC()})
	}
	for _, x := range d.Solicitudes {
		p.Items = append(p.Items, p.peticion(x))
	}
	if p.Screen == "requests" && p.Tab == "pending" {
		p.seleccion(d)
	}
	if !p.operacionValida() {
		p.Op = ""
		if p.Err == "" {
			p.Err = "stale"
		}
	}
	return p
}

func nombreCliente(c store.Cliente) string {
	if strings.TrimSpace(c.Nombre) == "" {
		return c.ID
	}
	return c.Nombre
}
func (p *Panel) seleccion(d *store.PanelAdmin) {
	rid := p.Query("rid")
	if p.Query("resolved") != "" {
		if d.Resuelta == nil {
			p.Err = "stale"
			return
		}
		p.Resolved = p.peticion(*d.Resuelta)
		if p.Notice == "" {
			p.Notice = "recorded"
		}
		for i, a := range p.Notices {
			if a.UserID == p.Resolved.Who && a.Grupo == p.Resolved.Tool && p.Resolved.Status == "approved" {
				p.PendingMail = &p.Notices[i]
				if p.Notice == "recorded" {
					p.Notice = "mailUnavailable"
				}
			}
		}
		return
	}
	if rid == "none" {
		return
	}
	for _, x := range p.Items {
		if (x.ID == rid || rid == "") && p.Subject != nil && x.Who == p.Subject.ID {
			p.Focus = x
			return
		}
	}
	if rid != "" && p.Err == "" {
		p.Err = "resolved"
	}
}

func (p *Panel) operacionValida() bool {
	switch p.Op {
	case "":
		return true
	case "invite":
		return p.Screen == "home" || p.Screen == "people"
	case "approve", "deny":
		if p.Focus == nil || p.Focus.ID != p.Query("rid") || p.Subject.Self || p.Subject.State != "active" {
			return false
		}
		a := p.Product(p.Focus.Tool)
		return p.Op == "deny" || a.Requestable && a.Client != "" && !a.Role
	case "client", "link", "unlink":
		if p.Screen != "tools" || p.App == nil || p.App.Role {
			return false
		}
		if p.Op == "unlink" {
			return p.App.Client != ""
		}
		if p.Op == "link" {
			return p.Query("choice") != p.App.Client && slices.ContainsFunc(p.Clients, func(c store.Cliente) bool { return c.ID == p.Query("choice") })
		}
		return true
	}
	u := p.Subject
	if p.Screen != "profile" || u == nil || u.Self {
		return false
	}
	switch p.Op {
	case "grant":
		return u.State == "active" && p.App != nil && !u.Has(p.App.ID) && (p.App.Role || p.App.Client != "") && p.PendingTool(p.App.ID) == nil
	case "remove":
		return p.App != nil && u.Has(p.App.ID)
	case "resend":
		return u.State == "invited" || u.State == "unconfirmed"
	case "block", "select":
		return u.State == "active"
	case "unblock":
		return u.State == "blocked"
	case "logout":
		return true
	}
	return false
}

func (p *Panel) PendingTool(id string) *peticionAdmin {
	for _, x := range p.Pending {
		if x.Tool == id {
			return x
		}
	}
	return nil
}
func (p *Panel) Product(id string) *productoAdmin {
	if a := p.productos[id]; a != nil {
		return a
	}
	return &productoAdmin{ID: id, Name: id, Icon: "app"}
}
func (p *Panel) ToolName(id string) string         { return p.Product(id).Name }
func (p *Panel) Split(s string) []string           { return strings.Fields(s) }
func (p *Panel) Estado(s string) map[string]string { return map[string]string{"s": s, "text": p.T(s)} }
func (p *Panel) Context() string                   { return p.Q.Encode() }
func (p *Panel) Flags() bool {
	return p.Role != "" || p.Search != "" || p.Tool != "" || p.Reason != "" || p.Query("sort") != ""
}
func (p *Panel) ReasonKey(r *peticionAdmin) string {
	if r.Reason == "first" {
		return "first"
	}
	return "again"
}

func (p *Panel) T(k string, args ...any) string {
	texto := catalogos[p.Lang]["Adm_"+k]
	if len(args) == 0 {
		return texto
	}
	// Reemplazar de una vez evita que el nombre de una cuenta se
	// interprete como otra marca del catálogo.
	var pares []string
	for i, value := range args {
		pares = append(pares, "{"+strconv.Itoa(i+1)+"}", fmt.Sprint(value))
	}
	return strings.NewReplacer(pares...).Replace(texto)
}
func (p *Panel) By(por string) string {
	switch por {
	case "automática", "automatica", "auto":
		return p.T("system")
	case "":
		return p.T("missing")
	}
	if strings.EqualFold(por, p.Owner) {
		return p.T("you")
	}
	return por
}
func (p *Panel) HistNote(r *peticionAdmin) string {
	if r.Reason == "rejected" || r.Reason == "withdrawn" {
		if r.Previous.IsZero() {
			return p.T("why." + r.Reason + "Undated")
		}
		return p.T("why."+r.Reason, p.Date(r.Previous))
	}
	return p.T("why." + r.Reason)
}
func (p *Panel) NoticeText() string {
	if p.Resolved != nil {
		r := p.Resolved
		return p.T("msg."+p.Notice, r.User.Name, p.ToolName(r.Tool), p.T(r.Status))
	}
	return p.T("msg." + p.Notice)
}
func (p *Panel) Since(t time.Time) string {
	if t.IsZero() {
		return p.T("never")
	}
	diff := int(time.Since(t).Minutes())
	switch {
	case diff < 1:
		return p.T("now")
	case diff < 60:
		return p.T("mins", diff)
	case diff < 1440:
		return p.T("hours", diff/60)
	case diff < 10080:
		return p.T("days", diff/1440)
	default:
		return p.Date(t)
	}
}
func (p *Panel) Date(t time.Time) string {
	if t.IsZero() {
		return p.T("never")
	}
	m := strings.Fields(p.T("months"))[int(t.Month())-1]
	if p.Lang == "en" {
		return fmt.Sprintf("%s %d, %d", m, t.Day(), t.Year())
	}
	punct := ""
	if p.Lang == "de" {
		punct = "."
	}
	return fmt.Sprintf("%d%s %s %d", t.Day(), punct, m, t.Year())
}
func (p *Panel) Stamp(t time.Time) string {
	if t.IsZero() {
		return p.T("never")
	}
	return p.Date(t) + " · " + p.Clock(t)
}
func (p *Panel) Clock(t time.Time) string {
	return t.Format("15:04") + "\u00a0UTC"
}
func (p *Panel) IconFor(kind string) string {
	return map[string]string{"roleRemoved": "minus", "reinvited": "mail", "approved": "check", "rejected": "x", "granted": "key", "auto": "bolt", "invited": "mail", "withdrawn": "minus", "blocked": "ban", "unblocked": "unlock", "resent": "mail", "signedOut": "logout", "linkedOK": "link", "unlinkedOK": "unplug"}[kind]
}
func (p *Panel) Description() string {
	who, tool := "", ""
	if p.Subject != nil {
		who = p.Subject.Name
	}
	if p.Op == "approve" || p.Op == "deny" || p.Op == "resendMail" {
		if p.Focus == nil {
			return ""
		}
		who = p.Focus.User.Name
		tool = p.ToolName(p.Focus.Tool)
	}
	if k := p.Query("target"); k != "" {
		tool = p.ToolName(k)
	}
	if p.Op == "remove" && p.App.Role {
		if p.Query("target") == p.Admin {
			return p.T("desc.removeAdmin", who, tool)
		}
		return p.T("desc.removeRole", who, tool)
	}
	if p.Op == "grant" && p.App.Role {
		return p.T("desc.role", who, tool)
	}
	n, cliente := 0, p.Query("choice")
	if p.App != nil {
		n = p.App.Count
	}
	for _, c := range p.Clients {
		if c.ID == cliente {
			cliente = c.Nombre
			break
		}
	}
	return p.T("desc."+p.Op, who, tool, n, cliente)
}
func (p *Panel) Quantity(n int, singular, plural string) string {
	if n == 1 {
		return p.T(singular, n)
	}
	return p.T(plural, n)
}
func (p *Panel) chartY(i int) int {
	a := p.Altas
	high := 3
	for _, n := range a {
		high = max(high, n)
	}
	return 83 - (62*a[i])/high
}
func (p *Panel) LastY() int { return p.chartY(13) }
func (p *Panel) Trend() string {
	var b strings.Builder
	fmt.Fprintf(&b, "M2 %d", p.chartY(0))
	for i := 1; i < 14; i++ {
		x := 2 + i*155/13
		fmt.Fprintf(&b, " C%d %d %d %d %d %d", x-6, p.chartY(i-1), x-6, p.chartY(i), x, p.chartY(i))
	}
	return b.String()
}

func (p *Panel) HasPicked(id string) bool { return slices.Contains(p.Picked, id) }

func (p *Panel) Action() string {
	return "/admin/" + map[string]string{"approve": "solicitud", "deny": "solicitud", "grant": "conceder", "remove": "revocar", "resend": "reenviar-invitacion", "block": "bloquear", "unblock": "bloquear", "logout": "cerrar-sesiones", "link": "vincular", "unlink": "vincular"}[p.Op]
}

type TextoAcceso struct{ Lang, Titulo, Saludo, Abrir, Gestion, Pie string }

func CorreoAcceso(lang, nombre, herramienta string) TextoAcceso {
	p := Panel{Lang: lang}
	return TextoAcceso{Lang: lang, Titulo: p.T("mail.subject", herramienta), Saludo: p.T("mail.hello", nombre, herramienta), Abrir: p.T("mail.open", herramienta), Gestion: p.T("mail.manage"), Pie: p.T("mail.footer")}
}
