package store

import (
	"errors"
	"testing"
	"time"

	"github.com/Ulzuhan/kaicorp-account/internal/policy"
)

func estadoDePrueba(t *testing.T, s *Store, usuario, grupo, estado string) {
	t.Helper()
	a, err := s.AccesosDe(t.Context(), usuario)
	if err != nil {
		t.Fatal(err)
	}
	v, ok := a.PorGrupo[grupo]
	if !ok || v.Estado != estado || v.Miembro != (estado == "activo") {
		t.Fatalf("estado de %s: %+v, se esperaba %q", grupo, v, estado)
	}
}

func probarSolicitud(t *testing.T, s *Store, usuario, grupo string, decision policy.Decision) {
	t.Helper()
	g, d, err := s.SolicitarAcceso(t.Context(), usuario, grupo, "account-admin")
	if err != nil || g == nil || g.Nombre != grupo || d != decision {
		t.Fatalf("pedir %s: %s, se esperaba %s, error %v", grupo, d, decision, err)
	}
}

func TestRetiradaPorHerramientaConOtraActiva(t *testing.T) {
	s, db := storeVinculos(t)
	ctx := t.Context()
	if err := s.Conceder(ctx, personaUno, "otra", "test"); err != nil {
		t.Fatal(err)
	}
	grantVinculo(t, db, personaUno, clienteViejo)
	for range 2 {
		if err := s.Revocar(ctx, personaUno, "herramienta"); err != nil {
			t.Fatal(err)
		}
	}
	estadoDePrueba(t, s, personaUno, "otra", "activo")
	estadoDePrueba(t, s, personaUno, "herramienta", "retirada")
	if vivosVinculo(t, db, clienteViejo) != 0 {
		t.Fatal("quedó el consentimiento anterior")
	}
	if n := cuentaVinculo(t, db, "account.solicitudes", "estado='retirada'"); n != 1 {
		t.Fatalf("retiradas: %d", n)
	}
	for range 2 {
		probarSolicitud(t, s, personaUno, "herramienta", policy.Pendiente)
	}
	estadoDePrueba(t, s, personaUno, "herramienta", "pendiente")
	if n := cuentaVinculo(t, db, "account.solicitudes", "estado='pendiente'"); n != 1 {
		t.Fatalf("pendientes: %d", n)
	}
	if err := s.Conceder(ctx, personaUno, "herramienta", "test"); err != nil {
		t.Fatal(err)
	}
	estadoDePrueba(t, s, personaUno, "herramienta", "activo")
	if n := cuentaVinculo(t, db, "account.solicitudes", "estado='aprobada' and resuelta is not null"); n != 1 {
		t.Fatalf("aprobadas: %d", n)
	}
	if vivosVinculo(t, db, clienteViejo) != 0 {
		t.Fatal("la concesión restauró el consentimiento")
	}
}

func TestDenegacionYDecisionAntiguaNoRecuperanElAcceso(t *testing.T) {
	s, db := storeVinculos(t)
	ctx := t.Context()
	if _, err := db.Exec(ctx, `insert into account.grupos(nombre,titulo,tipo,solicitable) values ('account-admin','Admin','rol',false)`); err != nil {
		t.Fatal(err)
	}
	if err := s.Conceder(ctx, personaUno, "account-admin", "test"); err != nil {
		t.Fatal(err)
	}
	pendiente := func() Solicitud {
		var x Solicitud
		x.UserID = personaDos
		x.Grupo = "herramienta"
		if err := db.QueryRow(ctx, `select id::text from account.solicitudes where estado='pendiente' and user_id=$1 and grupo=$2`, x.UserID, x.Grupo).Scan(&x.ID); err != nil {
			t.Fatal(err)
		}
		return x
	}
	resolver := func(x Solicitud, estado string) error {
		a, err := s.AutorizarAdmin(ctx, personaUno, "account-admin", personaDos)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Cerrar()
		return a.ResolverSolicitud(ctx, x, estado, "test")
	}
	probarSolicitud(t, s, personaDos, "herramienta", policy.Pendiente)
	primera := pendiente()
	if err := resolver(primera, "rechazada"); err != nil {
		t.Fatal(err)
	}
	if err := s.Conceder(ctx, personaDos, "otra", "test"); err != nil {
		t.Fatal(err)
	}
	estadoDePrueba(t, s, personaDos, "herramienta", "rechazada")
	probarSolicitud(t, s, personaDos, "herramienta", policy.Pendiente)
	if err := resolver(primera, "aprobada"); !errors.Is(err, ErrNoExiste) {
		t.Fatalf("resolución antigua: %v", err)
	}
	estadoDePrueba(t, s, personaDos, "herramienta", "pendiente")
	segunda := pendiente()
	if err := resolver(segunda, "aprobada"); err != nil {
		t.Fatal(err)
	}
	estadoDePrueba(t, s, personaDos, "herramienta", "activo")
	if err := resolver(segunda, "rechazada"); !errors.Is(err, ErrNoExiste) {
		t.Fatalf("rechazo tardío: %v", err)
	}
	if err := s.Revocar(ctx, personaDos, "herramienta"); err != nil {
		t.Fatal(err)
	}
	if err := resolver(segunda, "aprobada"); !errors.Is(err, ErrNoExiste) {
		t.Fatalf("repetición: %v", err)
	}
	estadoDePrueba(t, s, personaDos, "herramienta", "retirada")
	estadoDePrueba(t, s, personaDos, "otra", "activo")
}

func TestSolicitudPendienteConHistorialLargo(t *testing.T) {
	s, db := storeVinculos(t)
	ctx := t.Context()
	probarSolicitud(t, s, personaDos, "herramienta", policy.Pendiente)
	if _, err := db.Exec(ctx, `insert into account.solicitudes(user_id, grupo, estado)
  select $1,'otra','rechazada' from generate_series(1,65)`, personaDos); err != nil {
		t.Fatal(err)
	}
	if err := s.Conceder(ctx, personaDos, "otra", "test"); err != nil {
		t.Fatal(err)
	}
	estadoDePrueba(t, s, personaDos, "herramienta", "pendiente")
	probarSolicitud(t, s, personaDos, "herramienta", policy.Pendiente)
	if err := s.Conceder(ctx, personaDos, "herramienta", "test"); err != nil {
		t.Fatal(err)
	}
	if n := cuentaVinculo(t, db, "account.solicitudes", "estado='pendiente'"); n != 0 {
		t.Fatal("la concesión dejó pendiente una solicitud antigua")
	}
	if n := cuentaVinculo(t, db, "account.solicitudes", "estado='rechazada'"); n != 65 {
		t.Fatal("se modificó el historial de la otra herramienta")
	}
}

func TestHistorialDeBajaAnteriorYHerramientaNueva(t *testing.T) {
	s, db := storeVinculos(t)
	ctx := t.Context()
	if _, err := db.Exec(ctx, `insert into account.grupos(nombre,titulo,tipo,solicitable) values ('nueva','New','herramienta',true)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CrearSolicitud(ctx, personaUno, "otra", "aprobada", "test"); err != nil {
		t.Fatal(err)
	}
	estadoDePrueba(t, s, personaUno, "otra", "retirada")
	a, err := s.AccesosDe(ctx, personaUno)
	if err != nil {
		t.Fatal(err)
	}
	for nombre, automatica := range map[string]bool{"nueva": true, "otra": false} {
		g, err := s.Grupo(ctx, nombre)
		if err != nil || a.ActivacionInmediata(*g) != automatica {
			t.Fatalf("activación de %q: %v", nombre, err)
		}
	}
	probarSolicitud(t, s, personaUno, "nueva", policy.Automatica)
	probarSolicitud(t, s, personaUno, "otra", policy.Pendiente)
	if n := cuentaVinculo(t, db, "account.solicitudes", "resuelta < creada"); n != 0 {
		t.Fatal("historial con fecha de resolución anterior a la petición")
	}
	if _, err := s.RevocarTodo(ctx, personaUno); err != nil {
		t.Fatal(err)
	}
	for _, nombre := range []string{"herramienta", "nueva", "otra"} {
		estadoDePrueba(t, s, personaUno, nombre, "retirada")
	}
}

// La confirmación se muestra al terminar la espera. En ese instante se debe
// poder entrar con una emisión nueva, manteniendo el corte para la anterior.
func TestInicioInmediatoTrasCambioDeCredencial(t *testing.T) {
	s, db := storeVinculos(t)
	ctx := t.Context()
	reloj := func() int64 {
		t.Helper()
		var ahora time.Time
		if err := db.QueryRow(ctx, `select clock_timestamp()`).Scan(&ahora); err != nil {
			t.Fatal(err)
		}
		return ahora.Unix()
	}
	antes := reloj()
	_, err := s.CambiarCredencial(ctx, personaUno, antes, nil, func() (bool, error) { return true, nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := s.EsperarInicioPosterior(ctx, personaUno); err != nil {
		t.Fatal(err)
	}
	if err := s.CrearSesion(ctx, sesionParaCorte("nueva", personaUno, reloj())); err != nil {
		t.Fatalf("inicio inmediato después del aviso: %v", err)
	}
	if err := s.CrearSesion(ctx, sesionParaCorte("anterior", personaUno, antes)); !errors.Is(err, ErrCredencialAnterior) {
		t.Fatalf("la espera debe conservar el corte anterior: %v", err)
	}
}

func TestBajaHistoricaSinSolicitudExigeRevisionDelMismoCliente(t *testing.T) {
	s, db := storeVinculos(t)
	ctx := t.Context()
	grantVinculo(t, db, personaUno, clienteViejo)
	if err := s.Conceder(ctx, personaUno, "otra", "test"); err != nil {
		t.Fatal(err)
	}
	// Simula la baja anterior a 0014. El disparador revoca el consentimiento.
	if _, err := db.Exec(ctx, `delete from account.membresias where user_id=$1 and grupo='herramienta'`, personaUno); err != nil {
		t.Fatal(err)
	}
	estadoDePrueba(t, s, personaUno, "herramienta", "revisar")
	estadoDePrueba(t, s, personaUno, "otra", "activo")
	if n := cuentaVinculo(t, db, "account.solicitudes", "user_id=$1", personaUno); n != 0 {
		t.Fatalf("la lectura creó %d solicitudes", n)
	}
	if err := s.Conceder(ctx, personaDos, "otra", "test"); err != nil {
		t.Fatal(err)
	}
	probarSolicitud(t, s, personaDos, "herramienta", policy.Automatica)
	probarSolicitud(t, s, personaUno, "herramienta", policy.Pendiente)
	estadoDePrueba(t, s, personaUno, "herramienta", "pendiente")
	if err := s.Conceder(ctx, personaUno, "herramienta", "test"); err != nil {
		t.Fatal(err)
	}
	estadoDePrueba(t, s, personaUno, "herramienta", "activo")
	if n := cuentaVinculo(t, db, "auth.oauth_consents", "user_id=$1 and revoked_at is null", personaUno); n != 0 {
		t.Fatal("se reactivó una autorización retirada")
	}
}

func TestDesconexionVoluntariaConMembresiaNoFuerzaRevision(t *testing.T) {
	s, db := storeVinculos(t)
	grantVinculo(t, db, personaUno, clienteViejo)
	if err := s.RevocarGrants(t.Context(), personaUno, clienteViejo); err != nil {
		t.Fatal(err)
	}
	if vivosVinculo(t, db, clienteViejo) != 0 {
		t.Fatal("persiste la autorización del cliente")
	}
	estadoDePrueba(t, s, personaUno, "herramienta", "activo")
	probarSolicitud(t, s, personaUno, "otra", policy.Automatica)
	estadoDePrueba(t, s, personaUno, "otra", "activo")
}
