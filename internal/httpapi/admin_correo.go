package httpapi

import (
	"context"
	"errors"
	"log"
	"net/http"
	"slices"
	"time"

	"github.com/Ulzuhan/kaicorp-account/internal/correo"
	"github.com/Ulzuhan/kaicorp-account/internal/gotrue"
	"github.com/Ulzuhan/kaicorp-account/internal/store"
	"github.com/Ulzuhan/kaicorp-account/internal/web"
)

func (s *Server) adminInvitar(w http.ResponseWriter, r *http.Request) {
	a, autoridad := s.requiereAutoridadAdmin(w, r)
	if autoridad == nil {
		return
	}
	defer autoridad.Cerrar()
	ctx := r.Context()
	volver := func(clave string) { s.volverAdmin(w, r, "", clave) }
	valor, unico := campoPostUnico(r, "email")
	email, ok := correoValido(valor)
	if !ok || !unico {
		volver("err.invalidEmail")
		return
	}
	if len(r.PostForm["grupo"]) > 32 {
		volver("err.maxGroups")
		return
	}
	grupos := slices.Clone(r.PostForm["grupo"])
	slices.Sort(grupos)
	grupos = slices.Compact(grupos)
	// La invitación solo ofrece herramientas. Los roles se conceden desde
	// la ficha, con su propia confirmación y una cuenta ya verificada.
	for _, nombre := range grupos {
		g, err := s.st.Grupo(ctx, nombre)
		if err != nil || g.Tipo != store.TipoGrupoHerramienta || g.ClienteID == "" || g.Nombre == s.cfg.AdminGroup {
			volver("err.notPossible")
			return
		}
	}
	if err := autoridad.OrdenarInvitacion(ctx, email); err != nil {
		volver("err.saveError")
		return
	}
	// El proveedor también acepta invitaciones a direcciones aún pendientes.
	// Nunca se aplican los permisos de un alta nueva a una ficha que ya existe.
	if _, err := s.st.UsuarioPorCorreo(ctx, email); err == nil {
		volver("err.duplicate")
		return
	} else if !errors.Is(err, store.ErrNoExiste) {
		volver("err.saveError")
		return
	}
	generacion := autoridad.Generacion()
	destino, err := redireccionInvitacion(s.cfg.PublicURL, s.ses, email, web.Idioma(r, s.ses.Secure()))
	if err != nil {
		volver("err.inviteFailed")
		return
	}
	if err := autoridad.Verificar(ctx); err != nil {
		volver("err.stale")
		return
	}
	u, err := s.gt.AdminInvite(ctx, email, destino)
	if err != nil {
		var ge *gotrue.Error
		if errors.As(err, &ge) && ge.Status == http.StatusUnprocessableEntity {
			volver("err.duplicate")
			return
		}
		volver("err.inviteFailed")
		return
	}
	// Tras la llamada remota hay que volver a bloquear actor y destino en
	// orden y verificar la generación anterior. Una reconcesión no sirve.
	autoridad.Cerrar()
	nueva, err := s.st.AutorizarAdminEnGeneracion(ctx, a.UserID, s.cfg.AdminGroup, generacion, u.ID)
	if err != nil {
		volver("err.invitePartial")
		return
	}
	defer nueva.Cerrar()
	usuario, err := s.st.UsuarioPorCorreo(ctx, email)
	if err != nil || usuario.ID != u.ID || usuario.Confirmada || usuario.Bloqueada || nueva.EsActor(ctx, u.ID) {
		volver("err.invitePartial")
		return
	}
	registrarAdmin(ctx, nueva, "invited", u.ID, "")
	clave := "invitedOK"
	for _, grupo := range grupos {
		if err := nueva.Conceder(ctx, u.ID, grupo, a.Email); err != nil {
			clave = "err.invitePartial"
			continue
		}
		registrarAdmin(ctx, nueva, "granted", u.ID, grupo)
	}
	s.volverAdmin(w, r, u.ID, clave, "from", "people", "page", "", "tab", "access", "op", "")
}

func (s *Server) adminReenviarInvitacion(w http.ResponseWriter, r *http.Request) {
	s.accionFicha(w, r, func(a *store.AutoridadAdmin, uid string) string {
		ctx := r.Context()
		u, err := s.st.UsuarioPorID(ctx, uid)
		if err != nil || u.Confirmada || u.Bloqueada {
			return "err.stale"
		}
		destino, err := redireccionInvitacion(s.cfg.PublicURL, s.ses, u.Email, web.Idioma(r, s.ses.Secure()))
		if err != nil {
			return "err.inviteFailed"
		}
		if err := a.VerificarEfecto(ctx, uid); err != nil {
			return "err.stale"
		}
		enviada, err := s.gt.AdminInvite(ctx, u.Email, destino)
		if err != nil || enviada.ID != uid {
			return "err.inviteFailed"
		}
		registrarAdmin(ctx, a, "reinvited", uid, "")
		return "resendOK"
	})
}

// Un fallo de entrega no revierte ni repite una autorización. La decisión
// está confirmada antes del envío. Incluso si se cierra la pestaña se intenta
// dejar constancia de un fallo para poder reintentarlo desde otra sesión.
func (s *Server) notificarPermiso(ctx context.Context, a *store.AutoridadAdmin, user, grupo, exito, lang string) string {
	g, err := s.st.Grupo(ctx, grupo)
	if err != nil {
		return "mailUnavailable"
	}
	if g.Tipo != store.TipoGrupoHerramienta || g.URL == "" {
		if exito == "approved" {
			return "approvedOnly"
		}
		return exito
	}
	errEnvio := s.enviarAviso(ctx, a, user, g, lang)
	if errEnvio == nil {
		return exito
	}
	guardar, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := a.GuardarAviso(guardar, user, grupo); err != nil {
		log.Printf("guardar aviso de acceso pendiente: %v", err)
		return "mailUnavailable"
	}
	if errors.Is(errEnvio, correo.ErrSinConfirmacion) {
		return "mailUnavailable"
	}
	if exito == "grantOK" {
		return "grantPending"
	}
	return "mailError"
}

func (s *Server) enviarAviso(ctx context.Context, a *store.AutoridadAdmin, uid string, g *store.Grupo, lang string) error {
	if s.correo == nil {
		return correo.ErrSinRemitente
	}
	u, err := s.st.UsuarioPorID(ctx, uid)
	if err != nil {
		return err
	}
	if u.Bloqueada || !u.Confirmada || g.URL == "" || g.Tipo != store.TipoGrupoHerramienta {
		return store.ErrNoExiste
	}
	nombre := u.Nombre
	if nombre == "" {
		nombre = u.Email
	}
	if err := a.VerificarEfecto(ctx, uid); err != nil {
		return err
	}
	return s.correo.EnviarAcceso(ctx, u.Email, correo.Acceso{Idioma: lang, Nombre: nombre, Herramienta: g.Titulo, URL: g.URL, Cuenta: s.cfg.PublicURL.String() + "/?lang=" + lang})
}

func (s *Server) adminReenviarAviso(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	uid, ok := campoPostUnico(r, "user_id")
	id, okID := campoPostUnico(r, "aviso")
	_, a := s.requiereAutoridadAdmin(w, r, uid)
	if a == nil {
		return
	}
	defer a.Cerrar()
	desdeFicha := func(clave string) { s.volverAdmin(w, r, uid, clave, "resolved", "") }
	if !ok || !okID || !web.IDAdmin(uid) || !web.IDAdmin(id) || a.EsActor(ctx, uid) {
		desdeFicha("err.notPossible")
		return
	}
	grupo, err := a.ReservarAviso(ctx, uid, id)
	if err != nil {
		desdeFicha("err.stale")
		return
	}
	g, err := s.st.Grupo(ctx, grupo)
	if err == nil {
		err = s.enviarAviso(ctx, a, uid, g, web.Idioma(r, s.ses.Secure()))
	}
	if e := a.FinalizarAviso(ctx, uid, id, err == nil); e != nil {
		desdeFicha("err.mailUnknown")
		return
	}
	if errors.Is(err, correo.ErrSinConfirmacion) {
		desdeFicha("err.mailUnknown")
		return
	}
	if err != nil {
		desdeFicha("err.mailFailed")
		return
	}
	registrarAdmin(ctx, a, "resent", uid, grupo)
	desdeFicha("mailSuccess")
}
