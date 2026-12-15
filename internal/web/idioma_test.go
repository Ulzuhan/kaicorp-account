package web

import (
	"bytes"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestCatalogosCompletos(t *testing.T) {
	for idioma, textos := range catalogos {
		if len(textos) != len(catalogos["en"]) {
			t.Errorf("%s: número de textos incorrecto", idioma)
		}
		for clave := range catalogos["en"] {
			if strings.TrimSpace(textos[clave]) == "" {
				t.Errorf("%s: falta %s", idioma, clave)
			}
		}
	}
}

func TestPreferenciaDeIdioma(t *testing.T) {
	const vuelta = "/cuenta?tab=security"
	d := map[string]any{"Next": vuelta}
	r := httptest.NewRequest(http.MethodGet, "/entrar?lang=fr&email=private&token=private&next=other", nil)
	w := httptest.NewRecorder()
	Localizar(w, r, "entrar.html", d, true)
	if d["Lang"] != "fr" || d["Web"] != "https://kaicorplabs.com/fr" || w.Header().Get("Content-Language") != "fr" {
		t.Fatal("no se aplicó el idioma")
	}
	for _, op := range d["Idiomas"].([]Opcion) {
		u, err := url.Parse(op.Ruta)
		if err != nil || u.Query().Get("lang") != op.Codigo || u.Query().Get("next") != vuelta || len(u.Query()) != 2 {
			t.Errorf("enlace de idioma inesperado %q", op.Ruta)
		}
	}
	cs := w.Result().Cookies()
	if len(cs) != 1 || !cs[0].Secure || !cs[0].HttpOnly || cs[0].Path != "/" || cs[0].Domain != "" {
		t.Fatal("cookie de idioma incorrecta")
	}
	r = httptest.NewRequest(http.MethodGet, "/cuenta?lang=xx", nil)
	r.AddCookie(cs[0])
	w = httptest.NewRecorder()
	d = map[string]any{}
	Localizar(w, r, "cuenta.html", d, true)
	if d["Lang"] != "fr" || len(w.Result().Cookies()) != 0 {
		t.Fatal("se perdió la preferencia válida")
	}
}

func TestLoginSinDemo(t *testing.T) {
	tpl := template.Must(template.New("layout.html").ParseFS(EmbeddedFS, "templates/layout.html", "templates/entrar.html"))
	for _, idioma := range idiomas {
		datos := map[string]any{"Next": "/cuenta", "CSRF": "test-token", "Error": "Wrong email or password."}
		r := httptest.NewRequest(http.MethodGet, "/entrar?lang="+idioma.Codigo, nil)
		Localizar(httptest.NewRecorder(), r, "entrar.html", datos, true)
		var buf bytes.Buffer
		if err := tpl.ExecuteTemplate(&buf, "layout.html", datos); err != nil {
			t.Fatal(err)
		}
		pagina := buf.String()
		for _, valor := range []string{`action="/entrar"`, `name="password" type="password"`, `name="next" value="/cuenta"`, `name="_csrf" value="test-token"`, `name="remember"`, catalogos[idioma.Codigo]["Login"]} {
			if !strings.Contains(pagina, valor) {
				t.Errorf("%s: falta %s", idioma.Codigo, valor)
			}
		}
		if strings.Contains(pagina, "alex@example.org") || strings.Contains(pagina, "<fieldset disabled>") || strings.Contains(pagina, catalogos[idioma.Codigo]["DemoLogin"]) {
			t.Error("se activó la vista previa")
		}
	}
}

func TestIdiomaAlVolverDeHerramienta(t *testing.T) {
	for _, tc := range []struct{ host, query, cookies, want string }{
		{"account.kaicorplabs.com", "", "kc_ui_lang=fr", "fr"},
		{"account.kaicorplabs.com", "", "kc_ui_lang=de; __Host-account_lang=fr", "de"},
		{"account.kaicorplabs.com", "?lang=es", "kc_ui_lang=fr", "es"},
		{"account.kaicorplabs.com", "", "kc_ui_lang=xx; __Host-account_lang=es", "es"},
		{"account.kaicorplabs.com", "", "kc_ui_lang=fr; kc_ui_lang=de", "en"},
		{"account.example.org", "", "kc_ui_lang=fr", "en"},
		{"account.kaicorplabs.com", "", "kc_review_lang=es", "en"},
	} {
		r := httptest.NewRequest("GET", "https://"+tc.host+"/entrar"+tc.query, nil)
		r.Header.Set("Cookie", tc.cookies)
		w := httptest.NewRecorder()
		d := map[string]any{"Next": "/cuenta"}
		Localizar(w, r, "entrar.html", d, true)
		if d["Lang"] != tc.want {
			t.Errorf("%+v: %v", tc, d["Lang"])
		}
	}
}
