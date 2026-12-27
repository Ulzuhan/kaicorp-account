package web

import (
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Ulzuhan/kaicorp-account/internal/store"
)

var idAdmin = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

func IDAdmin(id string) bool { return idAdmin.MatchString(strings.ToLower(id)) }

func opcionAdmin(in string, opciones ...string) string {
	if slices.Contains(opciones, in) {
		return in
	}
	return opciones[0]
}

func acotar(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	return string(r[:min(n, len(r))])
}

// FiltrosAdmin reconstruye solo el estado de navegación. Ni el destino de
// un POST, ni el actor, ni las confirmaciones de éxito proceden del retorno.
func FiltrosAdmin(in url.Values, persona, lang string) url.Values {
	q := url.Values{"lang": {lang}}
	set := func(k, v string) {
		if v != "" {
			q.Set(k, v)
		}
	}
	screen := opcionAdmin(in.Get("screen"), "home", "people", "requests", "activity", "tools")
	if persona != "" && IDAdmin(persona) {
		screen = "profile"
		q.Set("person", strings.ToLower(persona))
		q.Set("from", opcionAdmin(in.Get("from"), "people", "requests", "activity", "home", "tools"))
		q.Set("tab", opcionAdmin(in.Get("tab"), "access", "history", "security"))
		set("origin", opcionAdmin(in.Get("origin"), "", "pending", "history"))
	} else if in.Get("screen") == "" && in.Get("q") != "" {
		screen = "people"
	}
	q.Set("screen", screen)
	if screen == "requests" {
		q.Set("tab", opcionAdmin(in.Get("tab"), "pending", "history"))
	}
	for _, key := range []string{"page", "returnPage"} {
		if n, e := strconv.Atoi(in.Get(key)); e == nil && n > 1 && n <= 100000000 {
			q.Set(key, strconv.Itoa(n))
		}
	}
	if screen == "requests" || screen == "people" || screen == "profile" {
		set("q", acotar(in.Get("q"), 72))
		set("tool", acotar(in.Get("tool"), 128))
		if screen == "people" || q.Get("from") == "people" {
			set("status", opcionAdmin(in.Get("status"), "", "active", "blocked", "invited", "unconfirmed", "admins"))
			set("sort", opcionAdmin(in.Get("sort"), "", "az", "latest"))
		} else if q.Get("tab") == "history" && screen == "requests" || q.Get("origin") == "history" {
			set("status", opcionAdmin(in.Get("status"), "", "approved", "rejected", "withdrawn", "auto"))
		} else {
			set("reason", opcionAdmin(in.Get("reason"), "", "first", "again"))
			if id := strings.ToLower(in.Get("rid")); id != "" {
				if !IDAdmin(id) {
					id = "none"
				}
				q.Set("rid", id)
			}
			if screen == "requests" && IDAdmin(in.Get("resolved")) {
				q.Set("resolved", strings.ToLower(in.Get("resolved")))
			}
		}
	}
	op := opcionAdmin(in.Get("op"), "", "invite", "approve", "deny", "select", "grant", "remove", "resend", "block", "unblock", "logout", "client", "link", "unlink")
	if op != "" {
		q.Set("op", op)
		if slices.Contains([]string{"client", "link", "unlink", "grant", "remove"}, op) {
			set("target", acotar(in.Get("target"), 128))
		}
		if op == "link" && IDAdmin(in.Get("choice")) {
			set("choice", strings.ToLower(in.Get("choice")))
		}
		if op == "select" && in.Get("choice") == "roles" {
			set("choice", "roles")
		}
	}
	return q
}

func ConsultaPanel(q url.Values) store.ConsultaAdmin {
	f := store.ConsultaAdmin{Vista: q.Get("screen"), Persona: q.Get("person"), Pestana: q.Get("tab"), Buscar: q.Get("q"), Grupo: q.Get("tool"), Estado: q.Get("status"), Motivo: q.Get("reason"), Orden: q.Get("sort"), Resuelta: q.Get("resolved")}
	f.Pagina, _ = strconv.Atoi(q.Get("page"))
	if f.Vista == "requests" {
		f.Estado = map[string]string{"approved": "aprobada", "rejected": "rechazada", "withdrawn": "retirada", "auto": "automatica"}[f.Estado]
		if id := q.Get("rid"); IDAdmin(id) {
			f.Seleccion = id
		}
	}
	return f
}

func modificarAdmin(q url.Values, pares ...string) url.Values {
	out := url.Values{}
	for k, v := range q {
		out[k] = v
	}
	for i := 0; i+1 < len(pares); i += 2 {
		if pares[i+1] == "" {
			out.Del(pares[i])
		} else {
			out.Set(pares[i], pares[i+1])
		}
	}
	return out
}

// El único destino de vuelta posible es una de las dos rutas del panel.
func RutaAdmin(q url.Values, pares ...string) string {
	v := modificarAdmin(q, pares...)
	path := "/admin"
	if v.Get("screen") == "profile" && IDAdmin(v.Get("person")) {
		path += "/cuenta/" + v.Get("person")
		v.Del("screen")
	}
	v.Del("person")
	if len(v) == 0 {
		return path
	}
	return path + "?" + v.Encode()
}

func (p *Panel) Link(pares ...string) string { return RutaAdmin(p.Q, pares...) }
func (p *Panel) Clean(pares ...string) string {
	return RutaAdmin(modificarAdmin(p.Q, "op", "", "target", "", "choice", "", "resolved", ""), pares...)
}
func (p *Panel) Go(screen string, pares ...string) string {
	return RutaAdmin(url.Values{"screen": {screen}, "lang": {p.Lang}}, pares...)
}
func (p *Panel) Profile(id string, pares ...string) string {
	args := []string{"screen", "profile", "from", p.Screen, "person", id, "origin", p.Tab, "tab", "access", "returnPage", p.Query("page"), "page", ""}
	if p.Resolved != nil {
		args = append(args, "rid", "none")
	}
	return p.Clean(append(args, pares...)...)
}
func (p *Panel) Back() string {
	return p.Clean("screen", p.Query("from"), "person", "", "tab", p.Query("origin"), "origin", "", "from", "", "page", p.Query("returnPage"), "returnPage", "")
}
func (p *Panel) Section() string {
	switch p.Screen {
	case "profile":
		return "people"
	case "activity":
		return "home"
	}
	return p.Screen
}
func (p *Panel) Query(key string) string { return p.Q.Get(key) }
func (p *Panel) PageLink(diff int) string {
	return p.Clean("page", strconv.Itoa(p.PageNo+diff), "rid", "")
}
func (p *Panel) Current() string {
	if p.Focus == nil {
		return ""
	}
	return p.Focus.ID
}
func (p *Panel) Next() string {
	if len(p.Items) == 0 {
		return p.Go("requests")
	}
	return p.Clean("rid", p.Items[0].ID)
}
func (p *Panel) CloseURL() string {
	switch p.Op {
	case "grant":
		if p.App.Role {
			return p.Clean("op", "select", "choice", "roles")
		}
		return p.Clean("op", "select")
	case "link", "unlink":
		return p.Clean("op", "client", "target", p.App.ID)
	}
	return p.Clean()
}
