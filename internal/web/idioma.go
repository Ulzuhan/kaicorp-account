package web

import (
	"embed"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
)

//go:embed i18n/*.json
var ficheros embed.FS

type Textos map[string]string

type Opcion struct{ Codigo, Nombre, Ruta string }

var idiomas = []Opcion{{"en", "English", ""}, {"es", "Español", ""}, {"fr", "Français", ""}, {"de", "Deutsch", ""}}
var catalogos = cargar()

func cargar() map[string]Textos {
	out := map[string]Textos{}
	for _, idioma := range idiomas {
		b, err := ficheros.ReadFile("i18n/" + idioma.Codigo + ".json")
		if err != nil {
			panic(err)
		}
		var t Textos
		if err := json.Unmarshal(b, &t); err != nil {
			panic(err)
		}
		out[idioma.Codigo] = t
	}
	return out
}

// Alcance muestra lo que devuelve el proveedor también en las conexiones.
func (t Textos) Alcance(scope string) string {
	switch scope {
	case "openid":
		return t["ShareID"]
	case "email":
		return t["ShareEmail"]
	case "profile":
		return t["ShareName"]
	case "phone":
		return t["SharePhone"]
	}
	return scope
}

// Los grupos personalizados conservan el título y la descripción de la instalación.
func (t Textos) App(nombre string) string {
	switch strings.ToLower(nombre) {
	case "oneleft", "games", "docdrop", "secretdrop", "tabup", "trippanel", "linkup", "qr-forge", "pixelforge", "statusdrop":
		return strings.ToLower(nombre)
	default:
		return "app"
	}
}

func (t Textos) Descripcion(lang, nombre, original string) string {
	if lang == "en" && original != "" {
		return original
	}
	switch t.App(nombre) {
	case "oneleft":
		return t["OneLeft"]
	case "games":
		return t["Games"]
	case "trippanel":
		return t["TripPanel"]
	case "tabup":
		return t["TabUp"]
	case "qr-forge":
		return t["QRForge"]
	case "linkup":
		return t["LinkUp"]
	case "secretdrop":
		return t["SecretDrop"]
	case "docdrop":
		return t["DocDrop"]
	case "pixelforge":
		return t["Pixelforge"]
	case "statusdrop":
		return t["StatusDrop"]
	}
	return original
}

// Las fechas de sesión siguen indicando UTC. Se usa la convención del idioma
// de la pantalla sin deducir zona horaria o país del agente de usuario.
func (t Textos) Fecha(iso string) string {
	d, err := time.Parse("2006-01-02", iso)
	if err != nil {
		return iso
	}
	return d.Format(t["DateLayout"])
}

func (t Textos) Inicial(nombre string) string {
	for _, r := range strings.TrimSpace(nombre) {
		return string(unicode.ToUpper(r))
	}
	return "K"
}

var pantallas = map[string]string{
	"admin.html":   "Adm_title",
	"consent.html": "ContinueTo", "sin-acceso.html": "Access",
	"home.html": "MyTools", "cuenta.html": "Security", "entrar.html": "Login", "registro.html": "Signup",
	"recuperar.html": "Recover", "reenviar.html": "Resend", "factor.html": "Factor", "salir.html": "Logout",
	"registro-password.html": "Setup", "restablecer.html": "Recover",
}

// Una instalación propia nunca hereda preferencias de otros hosts.
func idiomaCompartido(r *http.Request, segura bool) string {
	nombre := "kc_ui_lang"
	switch {
	case segura && r.Host == "account.kaicorplabs.com":
	case !segura && r.Host == "127.0.0.1:4361":
		nombre = "kc_review_lang"
	default:
		return ""
	}
	if opciones := r.CookiesNamed(nombre); len(opciones) == 1 && catalogos[opciones[0].Value] != nil {
		return opciones[0].Value
	}
	return ""
}

func nombreIdioma(segura bool) string {
	if segura {
		return "__Host-account_lang"
	}
	return "account_lang"
}

// Idioma también lo usa el servidor para formar los enlaces de correo.
func Idioma(r *http.Request, segura bool) string {
	if r.Method == http.MethodGet {
		if q := r.URL.Query()["lang"]; len(q) == 1 && catalogos[q[0]] != nil {
			return q[0]
		}
	}
	if preferencia := idiomaCompartido(r, segura); preferencia != "" {
		return preferencia
	}
	if c := r.CookiesNamed(nombreIdioma(segura)); len(c) == 1 && catalogos[c[0].Value] != nil {
		return c[0].Value
	}
	return "en"
}

// Localizar conserva sólo la ruta ya validada por el controlador.
func Localizar(w http.ResponseWriter, r *http.Request, pagina string, datos map[string]any, segura bool) {
	lang := Idioma(r, segura)
	titulo, traducida := pantallas[pagina]
	tituloOriginal, _ := datos["Title"].(string)
	if pagina == "cuenta.html" {
		datos["Section"] = seccionCuenta(r.URL.Query().Get("tab"), datos)
		titulo = "Account"
	}
	if r.Method == http.MethodGet {
		if q := r.URL.Query()["lang"]; len(q) == 1 && q[0] == lang {
			http.SetCookie(w, &http.Cookie{Name: nombreIdioma(segura), Value: lang, Secure: segura, HttpOnly: true, SameSite: http.SameSiteLaxMode, Path: "/", MaxAge: 180 * 86400})
		}
	}
	if (traducida || pagina == "correo.html") && r.Method == http.MethodGet {
		opciones := make([]Opcion, 0, len(idiomas))
		for _, op := range idiomas {
			q := url.Values{"lang": {op.Codigo}}
			if pagina == "entrar.html" || pagina == "registro.html" || pagina == "salir.html" || pagina == "recuperar.html" || pagina == "reenviar.html" {
				if vuelta, ok := datos["Next"].(string); ok && vuelta != "" && vuelta != "/" {
					q.Set("next", vuelta)
				}
			}
			if pagina == "cuenta.html" {
				q.Set("tab", datos["Section"].(string))
			}
			if pagina == "consent.html" || pagina == "sin-acceso.html" {
				// El idioma se cambia en el mismo consentimiento, sin copiar otros parámetros.
				if id := r.URL.Query().Get("authorization_id"); id != "" {
					q.Set("authorization_id", id)
				}
			}
			op.Ruta = "?" + q.Encode()
			if p, ok := datos["Panel"].(*Panel); ok {
				op.Ruta = p.Link("lang", op.Codigo)
			}
			opciones = append(opciones, op)
		}
		datos["Idiomas"] = opciones
	}
	t := catalogos[lang]
	if pagina == "cuenta.html" {
		titulo = map[string]string{"profile": "Profile", "password-change": "Password", "security": "Factor", "connected": "Connected", "sessions": "Sessions"}[datos["Section"].(string)]
	}
	if pagina == "consent.html" {
		if scopes, ok := datos["Scopes"].([]string); ok {
			claves := map[string]string{"Your account identifier": "ShareID", "Your email address": "ShareEmail", "Your name": "ShareName", "Your phone number": "SharePhone"}
			for i, valor := range scopes {
				if clave, ok := claves[valor]; ok {
					scopes[i] = t[clave]
				}
			}
		}
	}
	if mensaje, ok := datos["Flash"].(string); ok && (mensaje == catalogos["en"]["MsgCloseError"] || mensaje == catalogos["en"]["DisconnectFailed"] || mensaje == catalogos["en"]["FactorExpired"]) {
		datos["Error"] = mensaje
		delete(datos, "Flash")
	}
	datos["Lang"], datos["T"], datos["Pagina"] = lang, t, pagina
	w.Header().Set("Content-Language", lang)
	if pagina == "home.html" && datos["Title"] == "" {
		titulo = "Account"
	}
	if traducida {
		datos["Title"] = t[titulo]
	}
	if p, ok := datos["Panel"].(*Panel); ok {
		p.CSRF, _ = datos["CSRF"].(string)
		if p.Screen != "home" {
			datos["Title"] = p.T(p.Screen) + " · " + p.T("title")
		}
	}
	if pagina == "sin-acceso.html" && tituloOriginal != "" {
		datos["Title"] = t["Access"] + " · " + tituloOriginal
	}
	if pagina == "correo.html" && datos["Title"] == "Check your inbox" {
		datos["Title"] = t["Inbox"]
		datos["Mensaje"] = t["InboxInfo"]
	}
	if pagina == "correo.html" && datos["Title"] == "One confirmed, one to go" {
		datos["Title"] = t["OneMore"]
		datos["Mensaje"] = t["OneMoreInfo"]
	}
	// El enlace de correo contiene una prueba en el fragmento. Se respeta el
	// idioma de la sesión sin ofrecer enlaces que descartarían esa prueba.
	switch pagina {
	case "enlace.html":
		datos["Title"] = t["LinkLabel"]
	case "confirmar-correo.html":
		datos["Title"] = t["ChangeLabel"]
	}
	if lang != "en" {
		campos := []string{"Error", "Flash"}
		if pagina == "error.html" {
			campos = append(campos, "Title", "Mensaje")
		}
		for _, campo := range campos {
			if msg, ok := datos[campo].(string); ok {
				datos[campo] = traducirMensaje(t, msg)
			}
		}
	}
	prefijo := ""
	if lang != "en" {
		prefijo = "/" + lang
	}
	datos["Web"] = "https://kaicorplabs.com" + prefijo
	opciones, _ := datos["Idiomas"].([]Opcion)
	datos["Nav"] = NuevaNavegacion(lang, opciones)
}

// Los controladores de la cuenta redirigen a /cuenta tras el POST. Mantener
// la ficha del aviso sin alterar el destino ni los permisos del formulario.
func seccionCuenta(tab string, datos map[string]any) string {
	switch tab {
	case "security", "profile", "sessions", "connected", "password-change":
		return tab
	}
	if datos["MFA"] != nil || datos["Passkey"] != nil || datos["Enrolando"] != nil {
		return "security"
	}
	if aviso, ok := datos["Flash"].(string); ok && aviso != "" {
		for clave, texto := range catalogos["en"] {
			if aviso != texto {
				continue
			}
			switch clave {
			case "MsgRevoked":
				return "connected"
			case "MsgSignedOut", "MsgCloseError":
				return "sessions"
			case "MsgPassword", "MsgMatch", "MsgEnterPassword", "MsgWrongPassword", "MsgWeak":
				return "password-change"
			case "MsgFactorOn", "MsgNewKey", "MsgCancelled", "MsgRemoved":
				return "security"
			}
			if strings.HasPrefix(clave, "MsgMFA") {
				return "security"
			}
		}
	}
	return "profile"
}

func traducirMensaje(t Textos, msg string) string {
	switch msg {
	case "Wrong email or password.":
		return t["Wrong"]
	case "Your password is changed.":
		return t["MsgPassword"]
	case "The name has to be between 1 and 80 characters.":
		return t["InvalidName"]
	}
	if correo, ok := strings.CutPrefix(msg, "Your email is now "); ok {
		if correo, ok = strings.CutSuffix(correo, ". Use it to sign in from now on."); ok {
			return strings.Replace(t["EmailUpdated"], "{email}", correo, 1)
		}
	}
	// Algunos controladores añaden contexto a los errores de identidad.
	original := msg
	if sinPrefijo, ok := strings.CutPrefix(msg, "That did not work: "); ok {
		original = strings.TrimSuffix(sinPrefijo, " Try again.")
	}
	if clave := mensajesAcceso[original]; clave != "" {
		return t[clave]
	}
	for k, valor := range catalogos["en"] {
		if !strings.HasPrefix(k, "Adm_") && valor == original {
			return t[k]
		}
	}
	for sufijo, clave := range map[string]string{
		": access granted.":         "Granted",
		": request pending review.": "Waiting",
		" is by invitation only.":   "Invite",
	} {
		if strings.HasSuffix(msg, sufijo) {
			return strings.TrimSuffix(msg, sufijo) + " · " + t[clave]
		}
	}
	return msg
}
