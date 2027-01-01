package web

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Ulzuhan/kaicorp-account/internal/store"
)

const idPruebaPanel = "00000000-0000-4000-8000-000000000023"

func TestPanelTraduccionesYCamposLiterales(t *testing.T) {
	marca := regexp.MustCompile(`\{[1-9]\}`)
	for lang, c := range catalogos {
		for k, v := range catalogos["en"] {
			if !strings.HasPrefix(k, "Adm_") {
				continue
			}
			if strings.TrimSpace(c[k]) == "" {
				t.Errorf("%s sin %s", lang, k)
			}
			locales, originales := marca.FindAllString(c[k], -1), marca.FindAllString(v, -1)
			slices.Sort(locales)
			slices.Sort(originales)
			if !slices.Equal(locales, originales) {
				t.Errorf("marcas en %s %s: %v, se esperaban %v", lang, k, locales, originales)
			}
		}
		p := &Panel{Lang: lang}
		if len(strings.Fields(p.T("months"))) != 12 {
			t.Errorf("meses de %s", lang)
		}
		if !strings.Contains(p.T("msg.approved", "Eva {2}", "DocDrop"), "Eva {2}") {
			t.Fatal("el valor de otro usuario se volvió a interpolar")
		}
		email := CorreoAcceso(lang, "Alex", "TabUp")
		if !strings.Contains(email.Titulo, "TabUp") || !strings.Contains(email.Saludo, "Alex") || email.Pie == "" {
			t.Error("correo incompleto", lang)
		}
	}
}

func TestPanelFiltrosFichaYRetorno(t *testing.T) {
	filtro := url.Values{"screen": {"people"}, "q": {"  Zoë & 100%  "}, "status": {"active"}, "tool": {"qr"}, "page": {"7"}, "sort": {"az"}, "actor": {"externo"}, "notice": {"approved"}, "target": {"invalido"}, "next": {"//invalid.example/"}, "token": {"privado"}}
	q := FiltrosAdmin(filtro, "", "de")
	p := NuevoPanel(&store.PanelAdmin{Pagina: 7, Paginas: 12}, q, "", "", "rol", "", "")
	r, err := url.Parse(p.Profile(idPruebaPanel))
	if err != nil {
		t.Fatal(err)
	}
	if r.Path != "/admin/cuenta/"+idPruebaPanel || r.IsAbs() {
		t.Fatal(r)
	}
	ficha := NuevoPanel(&store.PanelAdmin{}, FiltrosAdmin(r.Query(), idPruebaPanel, "fr"), "", "", "rol", "", "")
	regreso, err := url.Parse(ficha.Back())
	if err != nil {
		t.Fatal(err)
	}
	got := regreso.Query()
	if regreso.Path != "/admin" || got.Get("screen") != "people" || got.Get("page") != "7" || got.Get("lang") != "fr" || got.Get("q") != "Zoë & 100%" || got.Get("tool") != "qr" || got.Get("status") != "active" || got.Get("sort") != "az" {
		t.Fatal(regreso)
	}
	for _, key := range []string{"notice", "actor", "target", "token", "next", "person", "returnPage"} {
		if got.Has(key) {
			t.Error("parámetro inesperado", key)
		}
	}
	if RutaAdmin(url.Values{"screen": {"profile"}, "person": {"//example.com"}}) != "/admin?screen=profile" {
		t.Error("destino inválido")
	}
}

func TestPanelNoSustituyeLaSolicitudElegida(t *testing.T) {
	d := &store.PanelAdmin{Persona: &store.PersonaPanel{Usuario: store.Usuario{ID: "ana"}, Estado: "active"}, Solicitudes: []store.SolicitudPanel{{Solicitud: store.Solicitud{ID: "otra", UserID: "ana", Estado: "pendiente", Grupo: "app"}}}}
	for _, rid := range []string{idPruebaPanel, "inválida", "none"} {
		q := FiltrosAdmin(url.Values{"screen": {"requests"}, "op": {"approve"}, "rid": {rid}}, "", "es")
		p := NuevoPanel(d, q, "yo", "", "admin", "", "")
		if p.Focus != nil || p.Op != "" {
			t.Fatalf("%s seleccionó otra solicitud", rid)
		}
	}
	d.Persona.Usuario.ID = idPruebaPanel
	q := FiltrosAdmin(url.Values{"op": {"block"}}, idPruebaPanel, "es")
	p := NuevoPanel(d, q, idPruebaPanel, "", "admin", "", "")
	if p.Op != "" || !p.Subject.Self {
		t.Fatal("la ficha propia permitía bloquearse")
	}
}
func TestPanelEstadosYFechas(t *testing.T) {
	at := time.Date(2026, 2, 1, 0, 15, 0, 0, time.FixedZone("UTC+1", 3600))
	if horaAdmin(&at).Day() != 31 {
		t.Error("la fecha no se normalizó al día UTC")
	}
	for lang := range catalogos {
		p := &Panel{Lang: lang}
		for _, motivo := range strings.Fields("first prior rejected withdrawn legacy review") {
			r := &peticionAdmin{Reason: motivo}
			if p.HistNote(r) == "" || strings.Contains(p.HistNote(r), "{1}") {
				t.Error(lang, motivo)
			}
		}
		for _, k := range strings.Fields("aprobada rechazada automatica retirada granted invited reinvited roleRemoved blocked unblocked signedOut linkedOK unlinkedOK resent") {
			if p.T("event."+estadoSolicitud(k)) == "" || p.IconFor(estadoSolicitud(k)) == "" {
				t.Error(lang, k)
			}
		}
	}
}
