package web

import (
	_ "embed"
	"encoding/json"
	"strings"
)

//go:embed navigation.json
var navJSON []byte

type Servicio struct {
	ID              string `json:"account_id"`
	Name, Slug, URL string
	Path            string `json:"project_path"`
	Switcher        bool   `json:"in_switcher"`
}
type Navegacion struct {
	Labels, Links, Locales map[string]string
	Status, Code           string
}

var catalogo struct {
	Labels   map[string]map[string]string
	Services []Servicio
}

func init() {
	if err := json.Unmarshal(navJSON, &catalogo); err != nil {
		panic(err)
	}
}
func Catalogo() []Servicio { return append([]Servicio(nil), catalogo.Services...) }
func SlugPublico(id string) string {
	for _, s := range catalogo.Services {
		if s.ID == id {
			return s.Slug
		}
	}
	return ""
}
func NuevaNavegacion(lang string, opciones []Opcion) Navegacion {
	n := Navegacion{Labels: catalogo.Labels[lang], Code: strings.ToUpper(lang), Links: map[string]string{}, Locales: map[string]string{}}
	for _, op := range opciones {
		n.Locales[op.Codigo] = op.Ruta
	}
	for _, s := range catalogo.Services {
		n.Links[s.Slug] = s.URL
	}
	n.Status = n.Links["statusdrop"]
	return n
}
