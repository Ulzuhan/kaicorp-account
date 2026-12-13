package httpapi

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/Ulzuhan/kaicorp-account/internal/config"
	"github.com/Ulzuhan/kaicorp-account/internal/correo"
)

// Sin ACCOUNT_SMTP_*, correo.Nuevo devuelve un *Remitente nil. Guardado tal cual
// en la interfaz del servidor no comparaba igual a nil: /api/health anunciaba
// smtp_configured=true y los avisos por correo no se saltaban.
func TestSinRemitenteNoHaySMTP(t *testing.T) {
	rem, err := correo.Nuevo("", "", "", "", "")
	if err != nil || rem != nil {
		t.Fatalf("sin configuración, correo.Nuevo debe dar (nil, nil): %v, %v", rem, err)
	}
	s := servidorLimitado(t, &config.Config{}, nil)
	conRem, err := New(s.cfg, nil, nil, s.ses, rem)
	if err != nil {
		t.Fatal(err)
	}
	if conRem.correo != nil {
		t.Fatal("un *correo.Remitente nil no debe quedar como remitente")
	}
	rr := httptest.NewRecorder()
	conRem.health(rr, httptest.NewRequest("GET", "/api/health", nil))
	var estado map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &estado); err != nil {
		t.Fatal(err)
	}
	if estado["smtp_configured"] != false {
		t.Fatalf("smtp_configured = %v, quería false", estado["smtp_configured"])
	}
}

// Con SMTP configurado sí hay remitente, y health lo dice.
func TestConRemitenteHaySMTP(t *testing.T) {
	rem, err := correo.Nuevo("smtp.example.test", "587", "usuario", "clave", "Account <account@example.test>")
	if err != nil || rem == nil {
		t.Fatalf("correo.Nuevo: %v, %v", rem, err)
	}
	s := servidorLimitado(t, &config.Config{}, nil)
	conRem, err := New(s.cfg, nil, nil, s.ses, rem)
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	conRem.health(rr, httptest.NewRequest("GET", "/api/health", nil))
	var estado map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &estado); err != nil {
		t.Fatal(err)
	}
	if estado["smtp_configured"] != true {
		t.Fatalf("smtp_configured = %v, quería true", estado["smtp_configured"])
	}
}
