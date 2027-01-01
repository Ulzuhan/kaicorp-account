package httpapi

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Ulzuhan/kaicorp-account/internal/web"
)

// El correo sirve para demostrar posesión del buzón. El regreso a una
// autorización en curso pertenece al navegador que la inició. Nunca se copia
// el identificador OAuth al correo ni se confía en el next de recuperación.
type regresoCorreo struct {
	Proposito string
	Huella    [32]byte
	Ruta      string
	Hasta     int64
}

const motivoRegreso = "account-mail-return-v1"

func (s *Server) cookieRegreso() string {
	if s.ses.Secure() {
		return "__Host-account_return"
	}
	return "account_return"
}

func (s *Server) ponerRegreso(w http.ResponseWriter, valor string, vida int) {
	http.SetCookie(w, &http.Cookie{Name: s.cookieRegreso(), Value: valor, Path: "/", MaxAge: vida, HttpOnly: true, Secure: s.ses.Secure(), SameSite: http.SameSiteLaxMode})
}

// Solo se reanudan la sección de cuenta y el consentimiento pendiente.
// En particular no se ejecuta como destino un enlace salido de un correo.
func (s *Server) rutaRegreso(raw string) string {
	if len(raw) > 2048 {
		return "/"
	}
	u, err := url.Parse(s.nextSeguro(raw))
	if err != nil || u.IsAbs() || u.Host != "" {
		return "/"
	}
	q := u.Query()
	switch u.Path {
	case "/oauth/consent":
		if aid := q.Get("authorization_id"); len(q["authorization_id"]) == 1 && aid != "" && len(aid) <= 128 {
			return "/oauth/consent?authorization_id=" + url.QueryEscape(aid)
		}
	case "/cuenta", "/cuenta/":
		switch tab := q.Get("tab"); tab {
		case "profile", "password-change", "security", "sessions", "connected":
			return "/cuenta?tab=" + tab
		}
		return "/cuenta"
	}
	return "/"
}

func (s *Server) guardarRegreso(w http.ResponseWriter, intent, next string) {
	ruta := s.rutaRegreso(next)
	if ruta == "/" {
		return
	}
	const vida = time.Hour
	payload, err := json.Marshal(regresoCorreo{motivoRegreso, sha256.Sum256([]byte(intent)), ruta, time.Now().Add(vida).Unix()})
	if err != nil {
		return
	}
	if valor, err := s.ses.Sellar(string(payload)); err == nil {
		s.ponerRegreso(w, valor, int(vida.Seconds()))
	}
}

func (s *Server) regresoCorreo(w http.ResponseWriter, r *http.Request, intent string) string {
	c := r.CookiesNamed(s.cookieRegreso())
	if len(c) != 1 || intent == "" {
		return "/"
	}
	plain, err := s.ses.Abrir(c[0].Value)
	var v regresoCorreo
	if err != nil || json.Unmarshal([]byte(plain), &v) != nil || v.Proposito != motivoRegreso || v.Huella != sha256.Sum256([]byte(intent)) || time.Now().Unix() >= v.Hasta {
		return "/"
	}
	s.ponerRegreso(w, "", -1)
	return s.rutaRegreso(v.Ruta)
}

func (s *Server) trasPassword(r *http.Request, next string) string {
	ruta := s.nextSeguro(next)
	if strings.HasPrefix(ruta, "/oauth/consent?") {
		u, err := url.Parse(ruta)
		if err != nil || s.st == nil {
			return "/"
		}
		if _, err = s.st.ClienteDeAutorizacion(r.Context(), u.Query().Get("authorization_id")); err != nil {
			return "/"
		}
	}
	return ruta
}

// Conserva sólo preferencias explícitas de interfaz en los saltos sin HTML.
// Evita propagar otros parámetros o cambiar URLs de terceros y enlaces firmados.
func (s *Server) conPreferencias(r *http.Request, ruta string) string {
	if r.Method != http.MethodGet {
		return ruta
	}
	u, err := url.Parse(ruta)
	if err != nil || u.IsAbs() || u.Host != "" || u.Fragment != "" {
		return ruta
	}
	switch u.Path {
	case "/", "/entrar", "/oauth/consent", "/cuenta", "/registro":
	default:
		return ruta
	}
	entrada, q := r.URL.Query(), u.Query()
	cambio := false
	if l := entrada["lang"]; len(l) == 1 && l[0] == web.Idioma(r, s.ses.Secure()) {
		q.Set("lang", l[0])
		cambio = true
	}
	if m := entrada["kc_theme"]; len(m) == 1 && (m[0] == "dark" || m[0] == "light" || m[0] == "system") {
		q.Set("kc_theme", m[0])
		cambio = true
	}
	if !cambio {
		return ruta
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// La etiqueta de origen no da acceso. Se toma del vínculo de la base y el
// catálogo público. No se consultan detalles de GoTrue al identificarla.
func (s *Server) origenAcceso(r *http.Request, datos map[string]any) {
	raw, _ := datos["Next"].(string)
	if raw == "" || s.st == nil {
		return
	}
	u, err := url.Parse(s.rutaRegreso(raw))
	if err != nil || u.Path != "/oauth/consent" {
		return
	}
	cid, err := s.st.ClienteDeAutorizacion(r.Context(), u.Query().Get("authorization_id"))
	if err != nil {
		return
	}
	g, err := s.st.GrupoDeCliente(r.Context(), cid)
	if err != nil {
		return
	}
	for _, t := range web.Catalogo() {
		if t.ID == g.Nombre && t.Switcher {
			datos["Origen"] = t
			return
		}
	}
}
