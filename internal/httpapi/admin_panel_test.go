package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"text/template"
	"time"

	"github.com/Ulzuhan/kaicorp-account/internal/config"
	"github.com/Ulzuhan/kaicorp-account/internal/session"
	"github.com/Ulzuhan/kaicorp-account/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	personaPanel   = "30000000-0000-4000-8000-000000000081"
	otraPanel      = "30000000-0000-4000-8000-000000000082"
	otraAdminPanel = "30000000-0000-4000-8000-000000000083"
)

func basePanel(t *testing.T) (*store.Store, *pgxpool.Pool) {
	t.Helper()
	st, db := baseConsentimiento(t)
	ctx := t.Context()
	if _, err := db.Exec(ctx, `alter table auth.oauth_clients add column client_name text,add column client_uri text,add column deleted_at timestamptz;
 update account.grupos set url='https://tool.kaicorplabs.com' where nombre='herramienta';`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `insert into auth.oauth_clients(id,client_name) values($1,'Tool') on conflict do nothing`, consentCliente); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `insert into auth.users(id,email,email_confirmed_at,raw_user_meta_data) values
 ($1,'alex@example.test',now(),'{"name":"Alex"}'),($2,'ana@example.test',now(),'{"name":"Ána Gómez"}'),
 ($3,'nieves@example.test',now(),'{"name":"<Nieves>"}'),($4,'otro@example.test',now(),'{"name":"Otro"}')`, consentPersona, personaPanel, otraPanel, otraAdminPanel); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{consentPersona, otraAdminPanel} {
		if err := st.Conceder(ctx, id, "rol", "test"); err != nil {
			t.Fatal(err)
		}
	}
	return st, db
}

func TestPanelLeeSinMutarYExigeAdministracion(t *testing.T) {
	st, db := basePanel(t)
	ctx := t.Context()
	if _, err := st.LeerPanel(ctx, personaPanel, "rol", store.ConsultaAdmin{Vista: "home"}); !errors.Is(err, store.ErrAdministradorRevocado) {
		t.Fatalf("sin rol: %v", err)
	}
	if _, err := db.Exec(ctx, `insert into auth.users(id,email,email_confirmed_at) select gen_random_uuid(),'persona'||x||'@example.test',now() from generate_series(1,95) x`); err != nil {
		t.Fatal(err)
	}
	before, err := st.RastroDe(ctx, consentPersona)
	if err != nil {
		t.Fatal(err)
	}
	for _, vista := range []string{"home", "people", "activity", "tools", "requests", "profile"} {
		f := store.ConsultaAdmin{Vista: vista, Pagina: 80}
		if vista == "profile" {
			f.Persona = personaPanel
			f.Pestana = "history"
		}
		p, err := st.LeerPanel(ctx, consentPersona, "rol", f)
		if err != nil {
			t.Fatal(vista, err)
		}
		if vista == "home" && (p.Cuentas != 99 || p.Activas != 99) {
			t.Error("resumen incompleto")
		}
		if vista == "people" && (p.Total != 99 || p.Pagina != 13 || len(p.Personas) != 3) {
			t.Errorf("paginación %d %d %d", p.Total, p.Pagina, len(p.Personas))
		}
	}
	for texto, n := range map[string]int{"ana gomez": 1, "ÁNA": 1, "_": 0, "%": 0, "persona": 95} {
		d, err := st.LeerPanel(ctx, consentPersona, "rol", store.ConsultaAdmin{Vista: "people", Buscar: texto, Orden: "az"})
		if err != nil || d.Total != n {
			t.Fatalf("buscar %q %v %v", texto, d, err)
		}
	}
	after, err := st.RastroDe(ctx, consentPersona)
	if err != nil || before != after {
		t.Fatal("la consulta cambió datos", before, after, err)
	}
}

func TestPanelHistorialColaYSeleccionFueraDePagina(t *testing.T) {
	st, db := basePanel(t)
	ctx := t.Context()
	if _, err := db.Exec(ctx, `insert into account.solicitudes(user_id,grupo,estado,creada,resuelta)
 select $1,'herramienta','retirada',now()-x*interval '1 hour',now()-x*interval '1 hour' from generate_series(1,65)x`, personaPanel); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `insert into auth.oauth_consents(user_id,client_id,revoked_at) values($1,$2,now())`, otraPanel, consentCliente); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `with nuevos as (insert into auth.users(id,email,email_confirmed_at)
 select gen_random_uuid(),'nuevo'||i||'@example.test',now() from generate_series(1,11)i returning id)
 insert into account.solicitudes(user_id,grupo,estado,creada)
 select id,'herramienta','pendiente',now()-interval '1 day' from nuevos`); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{personaPanel, otraPanel} {
		if _, err := st.CrearSolicitud(ctx, id, "herramienta", "pendiente", ""); err != nil {
			t.Fatal(err)
		}
	}
	xs, err := st.SolicitudesDe(ctx, personaPanel)
	if err != nil || len(xs) == 0 {
		t.Fatal(err)
	}
	d, err := st.LeerPanel(ctx, consentPersona, "rol", store.ConsultaAdmin{Vista: "requests", Seleccion: xs[0].ID})
	if err != nil {
		t.Fatal(err)
	}
	if d.Total != 13 || d.Pagina != 2 || d.Persona.ID != personaPanel || d.Pendientes != 13 {
		t.Fatalf("no se mantuvo la selección %+v", d)
	}
	d, err = st.LeerPanel(ctx, consentPersona, "rol", store.ConsultaAdmin{Vista: "requests", Motivo: "again"})
	if err != nil || len(d.Solicitudes) != 2 || d.Solicitudes[0].Motivo != "withdrawn" || d.Solicitudes[1].Motivo != "legacy" {
		t.Fatalf("motivos de revisión %+v %v", d, err)
	}
	d, err = st.LeerPanel(ctx, consentPersona, "rol", store.ConsultaAdmin{Vista: "profile", Persona: personaPanel, Pestana: "history", Pagina: 9, Buscar: "otro", Grupo: "distinto"})
	if err != nil || d.Total != 65 || len(d.Solicitudes) != 1 || len(d.PendientesPersona) != 1 {
		t.Fatalf("historial de ficha %+v %v", d, err)
	}
}

func TestPanelAvisoLigadoALaMembresiaYAlDestinatario(t *testing.T) {
	st, db := basePanel(t)
	ctx := t.Context()
	a, err := st.AutorizarAdmin(ctx, consentPersona, "rol", personaPanel, otraPanel)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Cerrar()
	if err := a.ConcederDesdePanel(ctx, personaPanel, "herramienta", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := a.ConcederDesdePanel(ctx, personaPanel, "herramienta", "admin"); !errors.Is(err, store.ErrNoExiste) {
		t.Fatal("concesión repetida", err)
	}
	id, err := a.GuardarAviso(ctx, personaPanel, "herramienta")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.ReservarAviso(ctx, otraPanel, id); !errors.Is(err, store.ErrNoExiste) {
		t.Fatal("destino cambiado", err)
	}
	if g, err := a.ReservarAviso(ctx, personaPanel, id); err != nil || g != "herramienta" {
		t.Fatal(g, err)
	}
	if _, err := a.ReservarAviso(ctx, personaPanel, id); !errors.Is(err, store.ErrNoExiste) {
		t.Fatal("reserva duplicada", err)
	}
	if err := a.FinalizarAviso(ctx, personaPanel, id, false); err != nil {
		t.Fatal(err)
	}
	d, err := st.LeerPanel(ctx, consentPersona, "rol", store.ConsultaAdmin{Vista: "home"})
	if err != nil || len(d.Avisos) != 1 {
		t.Fatal("no se puede reintentar", err)
	}
	anterior, err := st.MembresiasDe(ctx, personaPanel)
	if err != nil || len(anterior) != 1 {
		t.Fatal(err)
	}
	if err := a.RevocarVigente(ctx, personaPanel, "herramienta", &anterior[0].Desde, "alex@example.test"); err != nil {
		t.Fatal(err)
	}
	if err := a.ConcederDesdePanel(ctx, personaPanel, "herramienta", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := a.RevocarVigente(ctx, personaPanel, "herramienta", &anterior[0].Desde, "alex@example.test"); !errors.Is(err, store.ErrNoExiste) {
		t.Error("la ficha obsoleta revocó un permiso nuevo", err)
	}
	var retiradas int
	if err := db.QueryRow(ctx, `select count(*) from account.solicitudes where user_id=$1 and estado='retirada' and por='alex@example.test'`, personaPanel).Scan(&retiradas); err != nil || retiradas != 1 {
		t.Fatal("responsable de la retirada", retiradas, err)
	}
	if _, err := a.ReservarAviso(ctx, personaPanel, id); !errors.Is(err, store.ErrNoExiste) {
		t.Fatal("aviso antiguo", err)
	}
	nuevo, err := a.GuardarAviso(ctx, personaPanel, "herramienta")
	if err != nil || nuevo == id {
		t.Fatal(err)
	}
	if _, err := a.ReservarAviso(ctx, personaPanel, nuevo); err != nil {
		t.Fatal(err)
	}
	if err := a.FinalizarAviso(ctx, personaPanel, nuevo, true); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ReservarAviso(ctx, personaPanel, nuevo); !errors.Is(err, store.ErrNoExiste) {
		t.Fatal("ya entregado", err)
	}
	a.Cerrar()
	if err := st.BorrarRastro(ctx, personaPanel); err != nil {
		t.Fatal(err)
	}
	if r, err := st.RastroDe(ctx, personaPanel); err != nil || r.ActividadAdmin != 0 {
		t.Error("actividad residual", r, err)
	}
}

func TestPanelDosDecisionesSimultaneas(t *testing.T) {
	st, db := basePanel(t)
	ctx := t.Context()
	if _, err := st.CrearSolicitud(ctx, personaPanel, "herramienta", "pendiente", ""); err != nil {
		t.Fatal(err)
	}
	xs, err := st.SolicitudesDe(ctx, personaPanel)
	if err != nil || len(xs) != 1 {
		t.Fatal(err)
	}
	salida := make(chan error, 2)
	empezar := make(chan struct{})
	for actor, decision := range map[string]string{consentPersona: "aprobada", otraAdminPanel: "rechazada"} {
		go func() {
			<-empezar
			a, err := st.AutorizarAdmin(ctx, actor, "rol", personaPanel)
			if err == nil {
				err = a.ResolverSolicitud(ctx, xs[0], decision, "admin")
				a.Cerrar()
			}
			salida <- err
		}()
	}
	close(empezar)
	exito, obsoleta := 0, 0
	for range 2 {
		select {
		case err := <-salida:
			switch {
			case err == nil:
				exito++
			case errors.Is(err, store.ErrNoExiste):
				obsoleta++
			default:
				t.Error(err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("las decisiones se bloquearon")
		}
	}
	var estado string
	if err := db.QueryRow(ctx, "select estado from account.solicitudes where id=$1", xs[0].ID).Scan(&estado); err != nil {
		t.Fatal(err)
	}
	tiene, err := st.EsMiembro(ctx, personaPanel, "herramienta")
	if err != nil || exito != 1 || obsoleta != 1 || tiene != (estado == "aprobada") {
		t.Error(exito, obsoleta, estado, tiene, err)
	}
}

func TestPanelHTTPPrivadoYLocalizado(t *testing.T) {
	st, _ := basePanel(t)
	u, _ := url.Parse("https://account.example.com")
	m, err := session.New(make([]byte, 32), true, time.Hour, 24*time.Hour, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(&config.Config{PublicURL: u, AdminGroup: "rol"}, st, nil, m, nil)
	if err != nil {
		t.Fatal(err)
	}
	for lang, title := range map[string]string{"es": "Personas", "fr": "Personnes", "en": "People", "de": "Personen"} {
		for _, actor := range []string{consentPersona, personaPanel} {
			r := httptest.NewRequest("GET", "/admin?screen=people&lang="+lang, nil)
			r = r.WithContext(context.WithValue(r.Context(), claveSesion, &session.Actual{UserID: actor, Email: "operador@example.test"}))
			w := httptest.NewRecorder()
			s.admin(w, r)
			contenido := w.Body.String()
			if actor == personaPanel {
				if w.Code != http.StatusForbidden || strings.Contains(contenido, "nieves@example.test") || strings.Contains(contenido, "data-user=") {
					t.Fatal("sin rol", lang, w.Code)
				}
				continue
			}
			if w.Code != 200 || !strings.Contains(contenido, "<h1>"+title) || !strings.Contains(contenido, "&lt;Nieves&gt;") || !strings.HasSuffix(strings.TrimSpace(contenido), "</html>") || w.Header().Get("Content-Language") != lang {
				t.Fatal("directorio incompleto", lang, w.Code)
			}
		}
	}
}

func TestPanelSinPermisoVigenteNoPermiteCambios(t *testing.T) {
	st, db := basePanel(t)
	ctx := t.Context()
	a, err := st.AutorizarAdmin(ctx, consentPersona, "rol", personaPanel)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Cerrar()
	if _, err := st.CrearSolicitud(ctx, personaPanel, "herramienta", "pendiente", ""); err != nil {
		t.Fatal(err)
	}
	if err := a.ConcederDesdePanel(ctx, personaPanel, "herramienta", "admin"); !errors.Is(err, store.ErrNoExiste) {
		t.Fatal("se saltó la cola", err)
	}
	if err := a.CambiarCliente(ctx, "herramienta", otraPanel, ""); !errors.Is(err, store.ErrNoExiste) {
		t.Fatal("confirmación de vínculo antigua", err)
	}
	if _, err := db.Exec(ctx, "delete from account.membresias where user_id=$1 and grupo='rol'", consentPersona); err != nil {
		t.Fatal(err)
	}
	if err := a.ConcederDesdePanel(ctx, personaPanel, "rol", "admin"); !errors.Is(err, store.ErrAdministradorRevocado) {
		t.Fatal("rol retirado", err)
	}
	if err := a.RegistrarActividad(ctx, "signedOut", personaPanel, ""); !errors.Is(err, store.ErrAdministradorRevocado) {
		t.Fatal("actividad no autorizada", err)
	}
	if ok, err := st.EsMiembro(ctx, personaPanel, "rol"); ok || err != nil {
		t.Fatal("rol alterado", err)
	}
}

func TestPanelInvitacionLocalizadaConElMismoProposito(t *testing.T) {
	s := servidorEnlaceSinStore(t, func(http.ResponseWriter, *http.Request) { t.Error("el GET no consume la invitación") })
	const email = "nora@example.test"
	fuente, err := webPlantilla("invitacion.html")
	if err != nil {
		t.Fatal(err)
	}
	tpl, err := template.New("invitacion").Parse(string(fuente))
	if err != nil {
		t.Fatal(err)
	}
	for _, idioma := range []string{"es", "fr", "de", "en", "", "xx"} {
		dest, err := redireccionInvitacion(s.cfg.PublicURL, s.ses, email, idioma)
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(dest)
		if err != nil {
			t.Fatal(err)
		}
		if u.Path != "/verificar" || !s.validarIntencionInvitacion(u.Query().Get("invite"), email) {
			t.Fatal("invitación sin propósito", idioma)
		}
		var b strings.Builder
		if err = tpl.Execute(&b, map[string]string{"SiteURL": s.cfg.PublicURL.String(), "RedirectTo": dest, "Email": email, "TokenHash": "solo-fragmento"}); err != nil {
			t.Fatal(err)
		}
		esperado := idioma
		if idioma == "" || idioma == "xx" {
			esperado = "en"
			if u.Query().Has("lang") {
				t.Fatal("formato anterior", idioma)
			}
		}
		if !strings.Contains(b.String(), `<html lang="`+esperado+`">`) || !strings.Contains(b.String(), dest+"&type=invite#token_hash=solo-fragmento") || strings.Contains(b.String(), "&token_hash=") {
			t.Fatal("idioma o fragmento incorrecto", idioma)
		}
		r := peticionEnlace(t, http.MethodGet, u.RequestURI()+"&type=invite")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusOK || w.Header().Get("Content-Language") != esperado {
			t.Fatal("aceptación", idioma, w.Code, w.Header().Get("Content-Language"))
		}
	}
}
