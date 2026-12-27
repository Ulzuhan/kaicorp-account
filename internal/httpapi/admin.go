package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Ulzuhan/kaicorp-account/internal/store"
	"github.com/Ulzuhan/kaicorp-account/internal/web"
)

func (s *Server) adminCuenta(w http.ResponseWriter, r *http.Request) { s.admin(w, r) }

func (s *Server) admin(w http.ResponseWriter, r *http.Request) {
	a := s.requiereAdmin(w, r)
	if a == nil {
		return
	}
	id := r.PathValue("id")
	if id != "" && !web.IDAdmin(id) {
		s.errorPagina(w, r, http.StatusNotFound, "No such account", "There is no account with that id.")
		return
	}
	q := web.FiltrosAdmin(r.URL.Query(), id, web.Idioma(r, s.ses.Secure()))
	d, err := s.st.LeerPanel(r.Context(), a.UserID, s.cfg.AdminGroup, web.ConsultaPanel(q))
	switch {
	case errors.Is(err, store.ErrAdministradorRevocado):
		s.errorPagina(w, r, http.StatusForbidden, "Not allowed", "This page is for administrators.")
		return
	case errors.Is(err, store.ErrNoExiste):
		s.errorPagina(w, r, http.StatusNotFound, "No such account", "There is no account with that id.")
		return
	case err != nil:
		log.Printf("leer panel de administración: %v", err)
		s.errorPagina(w, r, http.StatusServiceUnavailable, "Administration unavailable", "Could not load the administration panel. Try again.")
		return
	}
	res := s.leerResultadoAdmin(w, r)
	aviso, fallo := res.Clave, ""
	if codigo, ok := strings.CutPrefix(aviso, "err."); ok {
		aviso, fallo = "", codigo
	}
	panel := web.NuevoPanel(d, q, a.UserID, a.Email, s.cfg.AdminGroup, aviso, fallo)
	if panel.Op == "invite" && panel.Err != "" {
		panel.Email = res.Email
		panel.Picked = res.Grupos
	}
	s.render(w, r, "admin.html", "Administration", map[string]any{"Panel": panel, "IsAdmin": true, "Flash": ""}, http.StatusOK)
}

// Las confirmaciones viajan en la cookie de un solo uso, vinculadas a la
// sesión y la ruta. Un enlace compartido no afirma que se guardó un cambio.
// El resumen de la solicitud resuelta sí se puede volver a consultar en BD.
type resultadoAdmin struct {
	Clave   string
	Vence   int64
	Destino [32]byte
	Email   string
	Grupos  []string
}

func destinoAdmin(r *http.Request, ruta string) [32]byte {
	a := sesionDe(r)
	return sha256.Sum256([]byte("admin-v1\x00" + a.UserID + "\x00" + a.ID + "\x00" + ruta))
}
func (s *Server) leerResultadoAdmin(w http.ResponseWriter, r *http.Request) resultadoAdmin {
	texto := s.leerFlash(w, r)
	if texto == "Choose at most 32 groups." {
		return resultadoAdmin{Clave: "err.maxGroups"}
	}
	valor, ok := strings.CutPrefix(texto, "admin.")
	if !ok {
		return resultadoAdmin{}
	}
	raw, err := s.ses.Abrir(valor)
	var res resultadoAdmin
	if err != nil || json.Unmarshal([]byte(raw), &res) != nil || res.Vence < time.Now().Unix() || res.Destino != destinoAdmin(r, r.URL.RequestURI()) {
		return resultadoAdmin{}
	}
	return res
}

// La ruta siempre se genera aquí. El campo context sólo conserva filtros,
// paginación y procedencia, nunca una dirección de redirección arbitraria.
func (s *Server) volverAdmin(w http.ResponseWriter, r *http.Request, persona, clave string, pares ...string) {
	valores, _ := url.ParseQuery(r.PostFormValue("context"))
	q := web.FiltrosAdmin(valores, persona, web.Idioma(r, s.ses.Secure()))
	if clave != "err.saveError" && clave != "err.invalidEmail" && clave != "err.duplicate" && clave != "err.inviteFailed" {
		q.Del("op")
		q.Del("choice")
		q.Del("target")
	}
	ruta := web.RutaAdmin(q, pares...)
	if clave == "err.maxGroups" {
		s.ponerFlash(w, "Choose at most 32 groups.")
	} else {
		resultado := resultadoAdmin{Clave: clave, Vence: time.Now().Add(2 * time.Minute).Unix(), Destino: destinoAdmin(r, ruta)}
		// Los borradores sólo viajan sellados al mismo operador y nunca en la URL.
		if q.Get("op") == "invite" && r.URL.Path == "/admin/invitar" {
			if email, ok := campoPostUnico(r, "email"); ok && len(email) <= 254 {
				resultado.Email = email
			}
			if len(r.PostForm["grupo"]) <= 32 {
				resultado.Grupos = r.PostForm["grupo"]
			}
		}
		raw, _ := json.Marshal(resultado)
		if len(raw) > 2300 {
			resultado.Email = ""
			resultado.Grupos = nil
			raw, _ = json.Marshal(resultado)
		}
		if token, err := s.ses.Sellar(string(raw)); err == nil {
			s.ponerFlash(w, "admin."+token)
		}
	}
	http.Redirect(w, r, ruta, http.StatusSeeOther)
}

func (s *Server) adminSolicitud(w http.ResponseWriter, r *http.Request) {
	if s.requiereAdmin(w, r) == nil {
		return
	}
	id, ok := campoPostUnico(r, "id")
	decision, _ := campoPostUnico(r, "decision")
	estado := map[string]string{"aprobar": "aprobada", "rechazar": "rechazada"}[decision]
	volver := func(clave string, pares ...string) {
		args := []string{"screen", "requests", "tab", "pending", "rid", "none", "resolved", ""}
		s.volverAdmin(w, r, "", clave, append(args, pares...)...)
	}
	if !ok || !web.IDAdmin(id) || estado == "" {
		volver("err.notPossible")
		return
	}
	x, err := s.st.Solicitud(r.Context(), id)
	if errors.Is(err, store.ErrNoExiste) {
		volver("err.resolved")
		return
	}
	if err != nil {
		volver("err.saveError", "rid", id)
		return
	}
	a, autoridad := s.requiereAutoridadAdmin(w, r, x.UserID)
	if autoridad == nil {
		return
	}
	defer autoridad.Cerrar()
	ctx := r.Context()
	if autoridad.EsActor(ctx, x.UserID) {
		volver("err.notPossible")
		return
	}
	if x.Estado != "pendiente" {
		volver("err.resolved", "resolved", id)
		return
	}
	u, err := s.st.UsuarioPorID(ctx, x.UserID)
	if err != nil || u.Bloqueada || !u.Confirmada {
		volver("err.stale", "rid", id)
		return
	}
	if estado == "aprobada" {
		g, err := s.st.Grupo(ctx, x.Grupo)
		if err != nil || g.ClienteID == "" {
			volver("err.notLinked", "rid", id)
			return
		}
	}
	if err := autoridad.ResolverSolicitud(ctx, *x, estado, a.Email); errors.Is(err, store.ErrNoExiste) {
		volver("err.stale")
	} else if err != nil {
		log.Printf("resolver solicitud %s: %v", x.ID, err)
		volver("err.saveError", "rid", id)
	} else if estado == "aprobada" {
		volver(s.notificarPermiso(ctx, autoridad, x.UserID, x.Grupo, "approved", web.Idioma(r, s.ses.Secure())), "resolved", x.ID)
	} else {
		volver("rejected", "resolved", x.ID)
	}
}

func registrarAdmin(ctx context.Context, a *store.AutoridadAdmin, clase, persona, grupo string) {
	if err := a.RegistrarActividad(ctx, clase, persona, grupo); err != nil {
		log.Printf("registrar actividad administrativa %s: %v", clase, err)
	}
}

func (s *Server) adminVincular(w http.ResponseWriter, r *http.Request) {
	_, autoridad := s.requiereAutoridadAdmin(w, r)
	if autoridad == nil {
		return
	}
	defer autoridad.Cerrar()
	grupo, ok := campoPostUnico(r, "grupo")
	anterior, cliente := r.PostFormValue("anterior"), r.PostFormValue("cliente_id")
	volver := func(m string) { s.volverAdmin(w, r, "", m, "screen", "tools") }
	if !ok || len(r.PostForm["anterior"]) != 1 || len(r.PostForm["cliente_id"]) != 1 || anterior == cliente || cliente != "" && !web.IDAdmin(cliente) {
		volver("err.stale")
		return
	}
	err := autoridad.CambiarCliente(r.Context(), grupo, anterior, cliente)
	if errors.Is(err, store.ErrNoExiste) {
		volver("err.stale")
		return
	}
	if err != nil {
		log.Printf("cambiar vínculo del cliente: %v", err)
		volver("err.notPossible")
		return
	}
	mensaje := "linkedOK"
	if cliente == "" {
		mensaje = "unlinkedOK"
	}
	registrarAdmin(r.Context(), autoridad, mensaje, "", grupo)
	volver(mensaje)
}

// Todas las acciones de ficha exigen una sola identidad canónica, distinta
// del actor. Incluso una ficha abierta antes de perder el rol se reautoriza.
func (s *Server) accionFicha(w http.ResponseWriter, r *http.Request, fn func(*store.AutoridadAdmin, string) string) {
	uid, unico := campoPostUnico(r, "user_id")
	_, autoridad := s.requiereAutoridadAdmin(w, r, uid)
	if autoridad == nil {
		return
	}
	defer autoridad.Cerrar()
	if !unico || !web.IDAdmin(uid) || autoridad.EsActor(r.Context(), uid) {
		s.volverAdmin(w, r, "", "err.notPossible", "screen", "people")
		return
	}
	s.volverAdmin(w, r, uid, fn(autoridad, uid))
}

func (s *Server) adminConceder(w http.ResponseWriter, r *http.Request) {
	s.accionFicha(w, r, func(a *store.AutoridadAdmin, uid string) string {
		grupo, ok := campoPostUnico(r, "grupo")
		if !ok {
			return "err.notPossible"
		}
		err := a.ConcederDesdePanel(r.Context(), uid, grupo, sesionDe(r).Email)
		if errors.Is(err, store.ErrNoExiste) {
			return "err.stale"
		}
		if err != nil {
			log.Printf("conceder acceso: %v", err)
			return "err.saveError"
		}
		return s.notificarPermiso(r.Context(), a, uid, grupo, "grantOK", web.Idioma(r, s.ses.Secure()))
	})
}

func (s *Server) adminRevocar(w http.ResponseWriter, r *http.Request) {
	s.accionFicha(w, r, func(a *store.AutoridadAdmin, uid string) string {
		grupo, ok := campoPostUnico(r, "grupo")
		if !ok {
			return "err.notPossible"
		}
		valor, ok := campoPostUnico(r, "desde")
		fecha, err := time.Parse(time.RFC3339Nano, valor)
		if !ok || err != nil {
			return "err.stale"
		}
		err = a.RevocarVigente(r.Context(), uid, grupo, &fecha, sesionDe(r).Email)
		if errors.Is(err, store.ErrNoExiste) {
			return "err.stale"
		}
		if err != nil {
			log.Printf("retirar acceso: %v", err)
			return "err.revoke"
		}
		if g, err := s.st.Grupo(r.Context(), grupo); err == nil && g.Tipo == store.TipoGrupoRol {
			registrarAdmin(r.Context(), a, "roleRemoved", uid, grupo)
		}
		return "removeOK"
	})
}

func (s *Server) adminCerrarSesiones(w http.ResponseWriter, r *http.Request) {
	s.accionFicha(w, r, func(a *store.AutoridadAdmin, uid string) string {
		if err := a.RevocarSesiones(r.Context(), uid); err != nil {
			log.Printf("cerrar sesiones: %v", err)
			return "err.sessions"
		}
		registrarAdmin(r.Context(), a, "signedOut", uid, "")
		return "logoutOK"
	})
}

func (s *Server) adminBloquear(w http.ResponseWriter, r *http.Request) {
	s.accionFicha(w, r, func(a *store.AutoridadAdmin, uid string) string {
		ctx := r.Context()
		accion, ok := campoPostUnico(r, "accion")
		if !ok || accion != "bloquear" && accion != "desbloquear" {
			return "err.notPossible"
		}
		u, err := s.st.UsuarioPorID(ctx, uid)
		if err != nil || u.Bloqueada != (accion == "desbloquear") {
			return "err.stale"
		}
		if err := a.VerificarEfecto(ctx, uid); err != nil {
			return "err.stale"
		}
		if accion == "desbloquear" {
			if err := s.gt.AdminBanUser(ctx, uid, "none"); err != nil {
				return "err.unblock"
			}
			registrarAdmin(ctx, a, "unblocked", uid, "")
			return "unblockOK"
		}
		// Aunque el proveedor de bloqueo no responda, se intenta el cierre y se
		// distingue un resultado parcial de un bloqueo completo.
		errBloqueo := s.gt.AdminBanUser(ctx, uid, "876000h")
		errSesiones := a.VerificarEfecto(ctx, uid)
		if errSesiones == nil {
			errSesiones = a.RevocarSesiones(ctx, uid)
		}
		if errBloqueo == nil {
			registrarAdmin(ctx, a, "blocked", uid, "")
		} else if errSesiones == nil {
			registrarAdmin(ctx, a, "signedOut", uid, "")
		}
		if err := errors.Join(errBloqueo, errSesiones); err != nil {
			log.Printf("bloqueo o cierre incompleto: %v", err)
			return "err.block"
		}
		return "blockOK"
	})
}
