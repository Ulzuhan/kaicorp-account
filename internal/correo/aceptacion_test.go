package correo

import (
	"errors"
	"io"
	"net/textproto"
	"testing"
)

type cierreSimulado struct{ resultado error }

func (c cierreSimulado) Close() error { return c.resultado }

func TestAceptacionSMTP(t *testing.T) {
	for _, caso := range []struct {
		nombre string
		data   error
		quit   error
		dudoso bool
	}{
		{"aceptado", nil, nil, false},
		{"corte tras 250", nil, io.EOF, false},
		{"respuesta perdida", io.ErrUnexpectedEOF, nil, true},
		{"respuesta inesperada", &textproto.Error{Code: 354, Msg: "pendiente"}, nil, true},
		{"rechazo temporal", &textproto.Error{Code: 452, Msg: "limite"}, nil, false},
		{"rechazo permanente", &textproto.Error{Code: 550, Msg: "rechazado"}, nil, false},
	} {
		t.Run(caso.nombre, func(t *testing.T) {
			llamadas := 0
			err := finalizarDatos(cierreSimulado{caso.data}, func() error { llamadas++; return caso.quit })
			if errors.Is(err, ErrSinConfirmacion) != caso.dudoso || !errors.Is(err, caso.data) {
				t.Fatalf("resultado inesperado: %v", err)
			}
			if (caso.data == nil && llamadas != 1) || (caso.data != nil && llamadas != 0) {
				t.Fatalf("despedidas: %d", llamadas)
			}
		})
	}
}
