package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestVistaLocal(t *testing.T) {
	servidor := demo()
	for _, idioma := range []string{"en", "es", "fr", "de"} {
		for _, ruta := range []string{"/", "/entrar", "/registro", "/recuperar", "/factor", "/cuenta", "/reenviar", "/correo"} {
			r := httptest.NewRequest(http.MethodGet, ruta+"?lang="+idioma, nil)
			w := httptest.NewRecorder()
			servidor.ServeHTTP(w, r)
			cuerpo := w.Body.String()
			if w.Code != http.StatusOK || !strings.Contains(cuerpo, `<html lang="`+idioma+`">`) || strings.Contains(cuerpo, `href="https://`) || strings.Contains(cuerpo, "ZgotmplZ") || strings.Contains(cuerpo, "&lt;no value&gt;") {
				t.Errorf("respuesta inesperada en %s (%s), estado %d", ruta, idioma, w.Code)
			}
			if !strings.Contains(w.Header().Get("Content-Security-Policy"), "form-action 'none'") {
				t.Fatal("se permiten envíos en la vista previa")
			}
			if (ruta == "/entrar" || ruta == "/cuenta") && !strings.Contains(cuerpo, "<fieldset disabled>") {
				t.Errorf("controles activos en %s", ruta)
			}
			w = httptest.NewRecorder()
			servidor.ServeHTTP(w, httptest.NewRequest(http.MethodPost, ruta, nil))
			if w.Code != http.StatusMethodNotAllowed {
				t.Errorf("POST en %s devolvió %d", ruta, w.Code)
			}
		}
	}
}
