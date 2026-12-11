package correo

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestPlantillasCambioCorreoSeparanLosBuzones(t *testing.T) {
	r, err := Nuevo("smtp.example.com", "587", "usuario", "clave", "KaiCorp Labs <account@example.com>")
	if err != nil {
		t.Fatal(err)
	}
	datos := CambioCorreo{
		Cuenta:    "https://account.example.com/security-overview",
		Confirmar: "https://account.example.com/cuenta/correo/confirmar#token=secreto-opaco",
	}
	var actual, propuesta bytes.Buffer
	if err := r.cambioIniciado.Execute(&actual, datos); err != nil {
		t.Fatal(err)
	}
	if err := r.cambioConfirmar.Execute(&propuesta, datos); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(actual.String(), datos.Cuenta) || strings.Contains(actual.String(), datos.Confirmar) {
		t.Fatalf("el aviso al buzón actual mezcló la prueba propuesta: %s", actual.String())
	}
	if !strings.Contains(propuesta.String(), "token=secreto-opaco") || strings.Contains(propuesta.String(), datos.Cuenta) {
		t.Fatalf("la prueba al buzón propuesto mezcló datos del actual: %s", propuesta.String())
	}
}

func TestMensajeAleatorioYSaneoCabeceras(t *testing.T) {
	r, err := Nuevo("smtp.example.com", "587", "usuario", "clave", "KaiCorp Labs <account@example.com>")
	if err != nil {
		t.Fatal(err)
	}
	msg1 := string(r.mensaje("dest@example.com", "Asunto\r\nBcc: atacante@example.com", "texto", "<p>html</p>"))
	msg2 := string(r.mensaje("dest@example.com", "Asunto normal", "texto", "<p>html</p>"))

	if strings.Contains(msg1, "\r\nBcc:") || !strings.Contains(msg1, "Subject: AsuntoBcc: atacante@example.com\r\n") {
		t.Fatalf("no se saneó CRLF en Subject: %s", msg1)
	}
	extraerLinea := func(msg, prefijo string) string {
		for _, linea := range strings.Split(msg, "\r\n") {
			if strings.HasPrefix(linea, prefijo) {
				return linea
			}
		}
		return ""
	}
	if extraerLinea(msg1, "Content-Type:") == extraerLinea(msg2, "Content-Type:") {
		t.Fatal("dos mensajes compartieron el mismo boundary MIME")
	}
	if extraerLinea(msg1, "Message-ID:") == extraerLinea(msg2, "Message-ID:") {
		t.Fatal("dos mensajes compartieron el mismo Message-ID")
	}
	if err := r.EnviarAcceso(context.Background(), "bad\r\n@example.com", Acceso{Herramienta: "StatusDrop"}); err == nil {
		t.Fatal("destinatario con CRLF debía rechazarse")
	}
}
