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

// Corresponde admite el nombre del producto y el identificador de Account
// del catálogo. Un permiso siempre se consulta por el grupo almacenado.
func (s Servicio) Corresponde(grupo string) bool {
	return grupo != "" && (grupo == s.Slug || grupo == s.ID)
}

func SlugPublico(id string) string {
	for _, s := range catalogo.Services {
		if s.Corresponde(id) {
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
		n.Destino(s.Slug, s.URL)
	}
	n.StatusDrop(n.Links["statusdrop"])
	return n
}

// Destino conserva el idioma de OneLeft, también si el grupo tiene URL propia.
func (n *Navegacion) Destino(slug, destino string) {
	if slug == "oneleft" || slug == "games" {
		destino = strings.TrimRight(destino, "/") + "/?lang=" + strings.ToLower(n.Code)
	}
	n.Links[slug] = destino
}

// StatusDrop mantiene la disponibilidad pública separada del panel con sesión.
func (n *Navegacion) StatusDrop(origin string) {
	base := strings.TrimRight(origin, "/")
	pref := "?lang=" + strings.ToLower(n.Code)
	n.Status = base + "/" + pref
	n.Links["statusdrop"] = base + "/app" + pref
}
