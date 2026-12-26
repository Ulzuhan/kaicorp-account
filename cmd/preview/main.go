// Vista local con datos ficticios. No carga la configuración ni los clientes
// de la aplicación y no registra rutas de escritura ni de autenticación.
package main

import (
	"bytes"
	"flag"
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
	Nombre, Titulo, Descripcion, URL, SSOURL           string
	Miembro, Pendiente, EsRol, Solicitable, Automatica bool
	Estado                                             string
}

func demo() http.Handler { return preview(false) }

func preview(standalone bool) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", web.StaticFS()))
	rutas := map[string]string{
		"/{$}": "home.html", "/cuenta": "cuenta.html", "/entrar": "entrar.html", "/registro": "registro.html",
		"/factor": "factor.html", "/recuperar": "recuperar.html", "/reenviar": "reenviar.html", "/correo": "correo.html",
	}
	if standalone {
		rutas["/oauth/consent"] = "consent.html"
		rutas["/solicitud"] = "sin-acceso.html"
		rutas["/destino"] = "home.html"
		rutas["/salir"] = "salir.html"
	}
	for ruta, pagina := range rutas {
		t := template.Must(template.New("layout.html").ParseFS(web.EmbeddedFS, "templates/layout.html", "templates/"+pagina))
		mux.HandleFunc("GET "+ruta, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			const correo = "alex@example.org"
			const nombre = "Alex Rivera"
			datos := map[string]any{"Preview": true, "Standalone": standalone, "AssetVersion": web.AssetVersion(), "Name": nombre, "Email": correo, "FactorID": "sample"}
			if pagina == "correo.html" {
				datos["Title"] = "Check your inbox"
			}
			if pagina == "home.html" || pagina == "cuenta.html" || pagina == "consent.html" || pagina == "sin-acceso.html" || pagina == "salir.html" {
				if !standalone {
					http.SetCookie(w, &http.Cookie{Name: "kc_pilot_alex", Value: "1", Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 3600})
				}
				datos["User"] = map[string]string{"Nombre": nombre, "Email": correo}
			}
			if !standalone && r.URL.Query().Get("lang") == "" {
				if c, err := r.Cookie("kc_pilot_lang"); err == nil {
					query := r.URL.Query()
					query.Set("lang", c.Value)
					r.URL.RawQuery = query.Encode()
				}
			}
			destino := r.URL.Query().Get("from")
			var producto web.Servicio
			for _, item := range web.Catalogo() {
				if item.Switcher && item.Slug == destino {
					producto = item
					break
				}
			}
			if producto.Slug == "" {
				for _, item := range web.Catalogo() {
					if item.Slug == "docdrop" {
						producto = item
						break
					}
				}
			}
			if standalone {
				switch ruta {
				case "/destino":
					datos["DemoTool"] = producto.Name
				case "/salir":
					datos["Next"] = "/"
				case "/oauth/consent":
					datos["Client"] = map[string]string{"Name": producto.Name, "URI": producto.URL}
					datos["Scopes"] = []string{"Your account identifier", "Your email address", "Your name"}
					datos["DemoReturn"] = "/destino?from=" + producto.Slug
				case "/solicitud":
					datos["Grupo"] = app{Nombre: "pixelforge", Titulo: "PixelForge", Solicitable: r.URL.Query().Get("estado") != "invitacion"}
					datos["Pendiente"] = r.URL.Query().Get("estado") == "pendiente"
					datos["Next"] = "/solicitud"
					datos["Estado"] = r.URL.Query().Get("estado")
				case "/entrar":
					if destino == "docdrop" {
						datos["DocReturn"] = "/destino?from=docdrop"
						datos["DemoContinue"] = "/oauth/consent?from=docdrop"
					}
					if r.URL.Query().Get("demo") == "error" {
						datos["Error"] = "Wrong email or password."
					}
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
			nav.StatusDrop("http://127.0.0.1:4371")
			for _, item := range web.Catalogo() {
				if !item.Switcher {
					continue
				}
				id, titulo := item.Slug, item.Name
				enlace := sitio + item.Path
				if id == "docdrop" {
					enlace = doc
				}
				if standalone {
					enlace = "/oauth/consent?from=" + id
				}
				if id == "statusdrop" {
					enlace = nav.Links[id]
				}
				nav.Links[id] = enlace
				miembro := id != "pixelforge"
				if standalone && r.URL.Query().Get("demo") == "empty" {
					// La cuenta vacía ilustra la primera alta con PixelForge.
					if id != "pixelforge" {
						continue
					}
					miembro = false
				}
				if !miembro {
					c, _ := r.Cookie("preview_app")
					miembro = c != nil && c.Value == id && r.URL.Query().Get("demo") == ""
					if pagina == "home.html" && id == "pixelforge" && r.URL.Query().Get("add") == id {
						http.SetCookie(w, &http.Cookie{Name: "preview_app", Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
						http.Redirect(w, r, "/", http.StatusSeeOther)
						return
					}
				}
				if miembro {
					concedidas++
				}
				apps = append(apps, app{Nombre: id, Titulo: titulo, URL: enlace, SSOURL: enlace, Miembro: miembro, Pendiente: standalone && !miembro && r.URL.Query().Get("demo") == "pending", Solicitable: true})
			}
			datos["TieneHerramienta"] = concedidas > 0
			disponibles, revisiones := 0, 0
			for i, h := range apps {
				if h.Pendiente {
					apps[i].Estado = "pendiente"
					revisiones++
				} else if !h.Miembro {
					disponibles++
				}
			}
			datos["Revisiones"], datos["Disponibles"] = revisiones, disponibles
			datos["Concedidas"], datos["HerramientasNav"], datos["Herramientas"] = concedidas, apps, apps
			if pagina == "cuenta.html" {
				datos["VerifiedFactor"] = true
				datos["Factores"] = []map[string]string{{"FactorType": "webauthn", "FriendlyName": "MacBook Pro", "Status": "verified", "ID": "sample"}}
				datos["Grants"] = []map[string]any{
					{"Client": map[string]string{"Name": "TripPanel", "ID": "trip"}, "GrantedAt": "2026-12-09"},
					{"Client": map[string]string{"Name": "LinkUp", "ID": "links"}, "GrantedAt": "2026-12-03"},
				}
				hoy := time.Date(2026, 12, 15, 14, 5, 0, 0, time.UTC)
				datos["Sesiones"] = []map[string]any{
					{"Actual": true, "Creada": hoy.Add(-2 * time.Hour), "Ultima": hoy, "Agente": "Safari · macOS"},
					{"Creada": hoy.Add(-4 * 24 * time.Hour), "Ultima": hoy.Add(-24 * time.Hour), "Agente": "Firefox · Android"},
				}
			}
			if c, err := r.Cookie("kc_pilot_flow"); !standalone && err == nil && c.Value != "" && pagina == "entrar.html" && r.URL.Query().Get("from") == "docdrop" {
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
			if standalone {
				for k, v := range nav.Locales {
					u, _ := url.Parse(v)
					q := u.Query()
					if ruta == "/destino" || ruta == "/oauth/consent" || ruta == "/entrar" && destino == "docdrop" {
						q.Set("from", producto.Slug)
					}
					if estado := r.URL.Query().Get("estado"); ruta == "/solicitud" && (estado == "pendiente" || estado == "invitacion") {
						q.Set("estado", estado)
					}
					if mode := r.URL.Query().Get("demo"); mode == "empty" || mode == "pending" || mode == "error" {
						q.Set("demo", mode)
					}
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
	solo := flag.Bool("standalone", false, "Vista independiente de las pantallas de Account")
	flag.Parse()
	dir := direccion
	if *solo {
		dir = "127.0.0.1:4344"
	}
	s := http.Server{Addr: dir, Handler: preview(*solo), ReadHeaderTimeout: 5 * time.Second}
	log.Printf("http://%s/entrar", dir)
	log.Fatal(s.ListenAndServe())
}
