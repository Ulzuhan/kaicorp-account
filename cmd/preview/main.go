// Vista local con datos ficticios. No carga la configuración ni los clientes
// de la aplicación y no registra rutas de escritura ni de autenticación.
package main

import (
	"bytes"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Ulzuhan/kaicorp-account/internal/web"
)

const direccion = "127.0.0.1:4174"

type app struct {
	Nombre, Titulo, Descripcion, URL, SSOURL string
	Miembro, Pendiente, EsRol, Solicitable   bool
}

func demo() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", web.StaticFS()))
	for ruta, pagina := range map[string]string{
		"/{$}": "home.html", "/cuenta": "cuenta.html", "/entrar": "entrar.html", "/registro": "registro.html",
		"/factor": "factor.html", "/recuperar": "recuperar.html", "/reenviar": "reenviar.html", "/correo": "correo.html",
	} {
		t := template.Must(template.New("layout.html").ParseFS(web.EmbeddedFS, "templates/layout.html", "templates/"+pagina))
		mux.HandleFunc("GET "+ruta, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			const correo = "alex@example.org"
			const nombre = "Alex Rivera"
			datos := map[string]any{"Preview": true, "AssetVersion": web.AssetVersion(), "Name": nombre, "Email": correo, "FactorID": "sample"}
			if pagina == "correo.html" {
				datos["Title"] = "Check your inbox"
			}
			if pagina == "home.html" || pagina == "cuenta.html" {
				http.SetCookie(w, &http.Cookie{Name: "kc_pilot_alex", Value: "1", Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 3600})
				datos["User"] = map[string]string{"Nombre": nombre, "Email": correo}
			}
			if r.URL.Query().Get("lang") == "" {
				if c, err := r.Cookie("kc_pilot_lang"); err == nil {
					query := r.URL.Query()
					query.Set("lang", c.Value)
					r.URL.RawQuery = query.Encode()
				}
			}
			web.Localizar(w, r, pagina, datos, false)
			sitio := strings.Replace(datos["Web"].(string), "https://kaicorplabs.com", "http://127.0.0.1:4173", 1)
			datos["Web"] = sitio
			var apps []app
			concedidas := 0
			nav := datos["Nav"].(web.Navegacion)
			lang := datos["Lang"].(string)
			doc := "http://127.0.0.1:4175/?lang=" + lang
			nav.Status = sitio + "/projects/statusdrop/"
			for _, item := range web.Catalogo() {
				if !item.Switcher {
					continue
				}
				id, titulo := item.Slug, item.Name
				enlace := sitio + item.Path
				if id == "docdrop" {
					enlace = doc
				}
				nav.Links[id] = enlace
				miembro := id != "pixelforge"
				if !miembro {
					c, _ := r.Cookie("preview_app")
					miembro = c != nil && c.Value == id
					if pagina == "home.html" && r.URL.Query().Get("add") == id {
						http.SetCookie(w, &http.Cookie{Name: "preview_app", Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
						http.Redirect(w, r, "/", http.StatusSeeOther)
						return
					}
				}
				if miembro {
					concedidas++
				}
				apps = append(apps, app{Nombre: id, Titulo: titulo, URL: enlace, SSOURL: enlace, Miembro: miembro, Solicitable: true})
			}
			datos["Concedidas"], datos["HerramientasNav"], datos["Herramientas"] = concedidas, apps, apps
			if pagina == "cuenta.html" {
				datos["Factores"] = []map[string]string{{"FactorType": "webauthn", "FriendlyName": "MacBook Pro", "Status": "verified", "ID": "sample"}}
				datos["Grants"] = []map[string]any{
					{"Client": map[string]string{"Name": "TripPanel", "ID": "trip"}, "GrantedAt": "2026-12-09"},
					{"Client": map[string]string{"Name": "LinkUp", "ID": "links"}, "GrantedAt": "2026-12-03"},
				}
				hoy := time.Date(2026, 12, 13, 14, 5, 0, 0, time.UTC)
				datos["Sesiones"] = []map[string]any{
					{"Creada": hoy.Add(-2 * time.Hour), "Ultima": hoy, "Agente": "Safari · macOS"},
					{"Creada": hoy.Add(-4 * 24 * time.Hour), "Ultima": hoy.Add(-24 * time.Hour), "Agente": "Firefox · Android"},
				}
			}
			if c, err := r.Cookie("kc_pilot_flow"); err == nil && c.Value != "" && pagina == "entrar.html" && r.URL.Query().Get("from") == "docdrop" {
				datos["DocReturn"] = doc
				datos["DemoContinue"] = "http://127.0.0.1:4176/continue?lang=" + lang
				for k, v := range nav.Locales {
					u, _ := url.Parse(v)
					q := u.Query()
					q.Set("from", "docdrop")
					u.RawQuery = q.Encode()
					nav.Locales[k] = u.String()
				}
			}
			datos["Nav"] = nav
			var buf bytes.Buffer
			if err := t.ExecuteTemplate(&buf, "layout.html", datos); err != nil {
				log.Print(err)
				http.Error(w, "Preview unavailable", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write(buf.Bytes())
		})
	}
	return mux
}

func main() {
	s := http.Server{Addr: direccion, Handler: demo(), ReadHeaderTimeout: 5 * time.Second}
	log.Printf("http://%s/entrar", direccion)
	log.Fatal(s.ListenAndServe())
}
