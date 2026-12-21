package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ulzuhan/kaicorp-account/internal/config"
	"github.com/Ulzuhan/kaicorp-account/internal/correo"
	"github.com/Ulzuhan/kaicorp-account/internal/gotrue"
	"github.com/Ulzuhan/kaicorp-account/internal/session"
	"github.com/Ulzuhan/kaicorp-account/internal/store"
)

func TestNavegacionDinamicaDesdeStoreYOrigenDeCasa(t *testing.T) {
	publica, _ := url.Parse("https://account.example.com")
	gt := gotrue.New("https://gotrue.example/auth/v1", "anon-test", "service-test")
	ses, err := session.New(make([]byte, 32), true, time.Hour, time.Hour, nil, gt)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(&config.Config{
		PublicURL:      publica,
		AdminGroup:     "account-admin",
		SessionOrigins: []string{"https://example.com"},
	}, nil, gt, ses, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.stSesion = fakeSesionStore{
		grupos: []store.Grupo{
			{Nombre: "oneleft", Titulo: "OneLeft", URL: "https://oneleft.example.com/", Tipo: store.TipoGrupoHerramienta},
			{Nombre: "private-tool", Titulo: "Private Tool", URL: "https://private-tool.example.com", Tipo: store.TipoGrupoHerramienta},
			{Nombre: "statusdrop", Titulo: "StatusDrop", Descripcion: "Simple status pages", URL: "https://status.example.com", Tipo: store.TipoGrupoHerramienta, Orden: 1},
			{Nombre: "account-admin", Titulo: "Admin", URL: "https://admin.example.com", Tipo: store.TipoGrupoRol, Orden: 2},
		},
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	s.render(rec, req, "home.html", "", nil, http.StatusOK)
	body := rec.Body.String()
	if !strings.Contains(body, `https://status.example.com/app?lang=`) || !strings.Contains(body, `https://status.example.com/?lang=`) || strings.Contains(body, "status.example.com/?sso=") || !strings.Contains(body, "Simple status pages") {
		t.Fatalf("el App Switcher/footer dinámico no renderizó StatusDrop desde el store: %s", body)
	}
	if !strings.Contains(body, `href="https://oneleft.example.com/?lang=en" class="kc-switcher-link"`) {
		t.Fatal("falta el enlace localizado de OneLeft")
	}
	if strings.Contains(strings.ToLower(body), "private-tool") || strings.Count(body, `class="kc-switcher-link"`) != 10 || !strings.Contains(body, `href="https://games.kaicorplabs.com/?lang=en"`) {
		t.Fatal("la navegación debe incluir solo las nueve herramientas publicadas y Estado aparte")
	}
	if strings.Contains(body, "https://admin.example.com") {
		t.Fatal("un grupo de tipo rol no debe aparecer en el App Switcher ni el footer")
	}

	if !s.origenDeCasa(t.Context(), "https://status.example.com") {
		t.Fatal("origenDeCasa debía autorizar dinámicamente una herramienta del store")
	}
	if s.origenDeCasa(t.Context(), "https://admin.example.com") {
		t.Fatal("origenDeCasa no debe autorizar un rol como origen CORS")
	}
	if s.origenDeCasa(t.Context(), "https://tabup.kaicorplabs.com") {
		t.Fatal("origenDeCasa no debe usar la lista estática de reserva para CORS")
	}
}

func TestCabecerasHSTSYCookieFlash(t *testing.T) {
	s := servidorMiddlewarePrueba(t)
	h := s.Handler()
	req := httptest.NewRequest(http.MethodGet, "/entrar", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("faltaba Strict-Transport-Security con PublicURL https")
	}

	httpURL, _ := url.Parse("http://127.0.0.1:3467")
	sHTTP, err := New(&config.Config{PublicURL: httpURL, InsecureCookies: true}, nil, s.gt, s.ses, nil)
	if err != nil {
		t.Fatal(err)
	}
	recHTTP := httptest.NewRecorder()
	sHTTP.cabeceras(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(recHTTP, req)
	if recHTTP.Header().Get("Strict-Transport-Security") != "" {
		t.Fatal("no debe emitirse HSTS en desarrollo HTTP")
	}

	flashRec := httptest.NewRecorder()
	s.ponerFlash(flashRec, "hola")
	cookies := flashRec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != cookieFlash || !cookies[0].Secure {
		t.Fatalf("cookie flash inesperada en modo seguro: %+v", cookies)
	}
}

func TestHealthIncluyeSMTPConfiguredYBloquearMFA(t *testing.T) {
	publica, _ := url.Parse("https://account.example.com")
	rem, err := correo.Nuevo("smtp.example.com", "587", "u", "p", "KaiCorp <no-reply@example.com>")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		cfg:       &config.Config{PublicURL: publica},
		correo:    rem,
		limitador: nuevoLimitador(),
	}
	rec := httptest.NewRecorder()
	s.health(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["smtp_configured"] != true {
		t.Fatalf("esperaba smtp_configured=true, obtenido: %v", out)
	}

	var dentro atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock := s.bloquearMFA("user-1")
			if dentro.Add(1) != 1 {
				t.Error("se solapó el mutex de MFA para el mismo usuario")
			}
			time.Sleep(time.Millisecond)
			dentro.Add(-1)
			unlock()
		}()
	}
	wg.Wait()
}
