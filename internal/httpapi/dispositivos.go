package httpapi

import (
	"strings"
	"time"

	"github.com/Ulzuhan/kaicorp-account/internal/store"
)

// La vista no necesita conocer portadores, claves de sesión ni el agente
// completo. El nombre es orientativo. Sólo el servidor marca la sesión actual.
type dispositivo struct {
	Actual         bool
	Agente         string
	Creada, Ultima time.Time
}

func dispositivos(sesiones []store.Sesion, id string) []dispositivo {
	salida := make([]dispositivo, 0, len(sesiones))
	for _, s := range sesiones {
		agente := s.Agente
		seleccionar := func(candidatos ...[2]string) string {
			for _, v := range candidatos {
				if strings.Contains(agente, v[0]) {
					return v[1]
				}
			}
			return ""
		}
		navegador := seleccionar([2]string{"Edg/", "Edge"}, [2]string{"Firefox/", "Firefox"}, [2]string{"FxiOS/", "Firefox"}, [2]string{"Chrome/", "Chrome"}, [2]string{"CriOS/", "Chrome"}, [2]string{"Safari/", "Safari"})
		sistema := seleccionar([2]string{"iPhone", "iPhone"}, [2]string{"iPad", "iPad"}, [2]string{"Android", "Android"}, [2]string{"Windows", "Windows"}, [2]string{"Macintosh", "macOS"}, [2]string{"Linux", "Linux"})
		if navegador != "" && sistema != "" {
			navegador += " · "
		}
		salida = append(salida, dispositivo{Actual: s.ID == id, Agente: navegador + sistema, Creada: s.Creada.UTC(), Ultima: s.Ultima.UTC()})
	}
	return salida
}
