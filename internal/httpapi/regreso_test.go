package httpapi

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	texttemplate "text/template"
	"time"

	"github.com/Ulzuhan/kaicorp-account/internal/config"
	"github.com/Ulzuhan/kaicorp-account/internal/session"
)

func servidorDeRegreso(t *testing.T) *Server {
	t.Helper()
	m, err := session.New(make([]byte, 32), true, time.Hour, time.Hour, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	base, _ := url.Parse("https://account.example.test")
	return &Server{cfg: &config.Config{PublicURL: base}, ses: m}
}

func TestRegresoSoloParaLaPeticionDelMismoNavegador(t *testing.T) {
	s := servidorDeRegreso(t)
	const destino = "/oauth/consent?authorization_id=prueba"
	w := httptest.NewRecorder()
	s.guardarRegreso(w, "registro-local", destino+"&lang=fr&dato=privado")
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatal("faltó la cookie de regreso")
	}
	c := cookies[0]
	if !c.HttpOnly || !c.Secure || c.Domain != "" || c.Path != "/" || c.MaxAge != 3600 || c.SameSite != http.SameSiteLaxMode || strings.Contains(c.Value, "prueba") {
		t.Fatal("atributos del regreso incorrectos")
	}
	leer := func(intent string, cs ...*http.Cookie) string {
		r := httptest.NewRequest(http.MethodPost, "/verificar", nil)
		for _, c := range cs {
			r.AddCookie(c)
		}
		salida := httptest.NewRecorder()
		ruta := s.regresoCorreo(salida, r, intent)
		if ruta != "/" && (len(salida.Result().Cookies()) != 1 || salida.Result().Cookies()[0].MaxAge >= 0) {
			t.Fatal("no se limpió el regreso")
		}
		return ruta
	}
	if leer("registro-local") != "/" || leer("otra-peticion", c) != "/" || leer("registro-local", c, c) != "/" || leer("registro-local", c) != destino {
		t.Fatal("regreso ligado a otra petición o navegador")
	}
}

func TestRegresoCorreoSoloReanudaDestinosDeCuenta(t *testing.T) {
	s := servidorDeRegreso(t)
	casos := map[string]string{
		"/cuenta?tab=security&dato=x":     "/cuenta?tab=security",
		"/cuenta?tab=connected":           "/cuenta?tab=connected",
		"/cuenta?tab=sessions":            "/cuenta?tab=sessions",
		"/cuenta?tab=no":                  "/cuenta",
		"https://trippanel.example.test/": "/",
		"/salir":                          "/", "/verificar": "/", "/admin": "/", "/oauth/consent": "/",
		"/oauth/consent?authorization_id=a&authorization_id=b": "/",
		"/oauth/consent?authorization_id=1&lang=de":            "/oauth/consent?authorization_id=1",
	}
	for input, want := range casos {
		if got := s.rutaRegreso(input); got != want {
			t.Errorf("regreso de %s: %s, se esperaba %s", input, got, want)
		}
	}
}

func TestEntradaConservaSoloPreferenciasExplicitas(t *testing.T) {
	s := servidorDeRegreso(t)
	for _, q := range []string{"lang=de&kc_theme=light", "lang=es&kc_theme=dark", "lang=fr&kc_theme=system", "lang=en&kc_theme=light", "lang=fr&lang=es&kc_theme=otro"} {
		r := httptest.NewRequest(http.MethodGet, "/oauth/consent?authorization_id=demo&debug=descartar&"+q, nil)
		w := httptest.NewRecorder()
		if s.requiereSesion(w, r) != nil || w.Code != 303 {
			t.Fatalf("primera visita %s", q)
		}
		u, err := url.Parse(w.Header().Get("Location"))
		if err != nil || u.Path != "/entrar" || u.Query().Get("next") != "/oauth/consent?authorization_id=demo" || strings.Contains(u.String(), "descartar") {
			t.Fatalf("regreso inesperado: %v", u)
		}
		if strings.Count(q, "lang=") == 1 {
			if u.Query().Get("lang") != r.URL.Query().Get("lang") || u.Query().Get("kc_theme") != r.URL.Query().Get("kc_theme") {
				t.Fatalf("preferencias perdidas: %v", u)
			}
		} else if len(u.Query()) != 1 {
			t.Fatal("se aceptaron preferencias ambiguas")
		}
	}
}

func TestConfirmacionYRecuperacionUsanIdiomaSinCambiarCapacidad(t *testing.T) {
	for f, path := range map[string]string{"confirmacion.html": "verificar", "recuperacion.html": "restablecer"} {
		data, err := webPlantilla(f)
		if err != nil {
			t.Fatal(err)
		}
		tpl, err := texttemplate.New(f).Parse(string(data))
		if err != nil {
			t.Fatal(err)
		}
		const site = "https://account.example.test"
		for _, lang := range []string{"en", "es", "de", "fr", "xx", ""} {
			dest := site + "/" + path + "?lang=" + lang + "&intent=demo"
			var out bytes.Buffer
			if err := tpl.Execute(&out, map[string]string{"SiteURL": site, "RedirectTo": dest, "TokenHash": "one-use", "Email": "user@example.test"}); err != nil {
				t.Fatal(err)
			}
			want := lang
			if lang == "" || lang == "xx" {
				want = "en"
			}
			html := out.String()
			if !strings.Contains(html, `<html lang="`+want+`">`) || !strings.Contains(html, "#token_hash=one-use") || strings.Contains(html, "&token_hash=") || strings.Contains(html, "authorization_id") {
				t.Errorf("mensaje %s en %q", f, lang)
			}
		}
	}
}

func TestFormularioDeCorreoExigeOrigenYOmiteParametros(t *testing.T) {
	s := servidorEnlaceSinStore(t, func(http.ResponseWriter, *http.Request) { t.Error("un GET no debe consultar al proveedor") })
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, peticionEnlace(t, http.MethodGet, "/verificar?type=email_change#token_hash=ficticio"))
	if w.Code != http.StatusOK || w.Header().Get("Referrer-Policy") != "strict-origin" || w.Header().Get("X-Frame-Options") != "DENY" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("política de la confirmación")
	}
	for _, origin := range []string{"null", "", "https://account.example.com", "https://app.example.com"} {
		r := httptest.NewRequest(http.MethodPost, "/verificar", nil)
		r.Header.Set("Origin", origin)
		if s.origenFormularioValido(r) != (origin == "https://account.example.com") {
			t.Errorf("origen %q", origin)
		}
	}
}
