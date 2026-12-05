package store

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	clienteAjeno    = "33333333-cccc-4000-8000-000000000003"
	clienteRetirado = "44444444-dddd-4000-8000-000000000004"
)

// sesionesConTokens acerca el doble de auth a GoTrue v2.197.0: cada sesión
// tiene id y sus refresh tokens cuelgan de ella con ON DELETE CASCADE
// (refresh_tokens_session_id_fkey). Las dos tablas son de supabase_auth_admin
// y llevan RLS, como en la imagen de Supabase: el runtime borra sólo con el
// GRANT y la política que le da db/bootstrap.sql.
func sesionesConTokens(t *testing.T, db *pgxpool.Pool) {
	t.Helper()
	if _, err := db.Exec(t.Context(), `alter table auth.sessions add column id uuid primary key default gen_random_uuid();
	create table auth.refresh_tokens(id bigserial primary key, token text not null unique,
		session_id uuid references auth.sessions(id) on delete cascade);
	alter table auth.sessions owner to supabase_auth_admin;
	alter table auth.refresh_tokens owner to supabase_auth_admin;
	alter table auth.sessions enable row level security;
	alter table auth.refresh_tokens enable row level security;`); err != nil {
		t.Fatal(err)
	}
}

// sesionOAuth abre una sesión del proveedor con su refresh token. cliente
// vacío es el login web, sin cliente OAuth. Pasa por las guardas de auth.
func sesionOAuth(t *testing.T, db *pgxpool.Pool, user, cliente, token string) string {
	t.Helper()
	var c *string
	if cliente != "" {
		c = &cliente
	}
	var id string
	if err := db.QueryRow(t.Context(), `insert into auth.sessions(user_id,oauth_client_id) values ($1,$2) returning id::text`, user, c).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(t.Context(), `insert into auth.refresh_tokens(token,session_id) values ($1,$2)`, token, id); err != nil {
		t.Fatal(err)
	}
	return id
}

func vivasOAuth(t *testing.T, db *pgxpool.Pool, id, token string) (sesion, refresh bool) {
	t.Helper()
	if err := db.QueryRow(t.Context(), `select
		exists(select 1 from auth.sessions where id=$1),
		exists(select 1 from auth.refresh_tokens where token=$2)`, id, token).Scan(&sesion, &refresh); err != nil {
		t.Fatal(err)
	}
	return sesion, refresh
}

func TestRevocarCierraSesionesOAuthComoLaGuarda(t *testing.T) {
	s, db := storeVinculos(t)
	sesionesConTokens(t, db)
	// clienteNuevo estuvo vinculado a otro grupo y hoy abre 'otra', de la que
	// personaUno sigue siendo miembro; clienteRetirado ya no abre nada.
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`update account.grupos set cliente_id=$1 where nombre='otra'`, []any{clienteNuevo}},
		{`insert into account.clientes_anteriores(cliente_id) values ($1),($2)`, []any{clienteNuevo, clienteRetirado}},
		{`insert into account.membresias(user_id,grupo,por) values ($1,'otra','test'),($2,'herramienta','test')`, []any{personaUno, personaDos}},
	} {
		if _, err := db.Exec(t.Context(), q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	grantVinculo(t, db, personaUno, clienteViejo)
	herramienta := sesionOAuth(t, db, personaUno, clienteViejo, "rt-herramienta")
	web := sesionOAuth(t, db, personaUno, "", "rt-web")
	ajena := sesionOAuth(t, db, personaUno, clienteAjeno, "rt-ajena")
	otraPersona := sesionOAuth(t, db, personaDos, clienteViejo, "rt-otra-persona")
	revinculada := sesionOAuth(t, db, personaUno, clienteNuevo, "rt-revinculada")
	// La guarda ya no admite esta sesión; simula una anterior a la guarda.
	if _, err := db.Exec(t.Context(), `alter table auth.sessions disable trigger account_valida_sesiones_oauth`); err != nil {
		t.Fatal(err)
	}
	retirada := sesionOAuth(t, db, personaUno, clienteRetirado, "rt-retirada")
	if _, err := db.Exec(t.Context(), `alter table auth.sessions enable trigger account_valida_sesiones_oauth`); err != nil {
		t.Fatal(err)
	}

	if err := s.Revocar(t.Context(), personaUno, "herramienta"); err != nil {
		t.Fatal(err)
	}
	if n := vivosVinculo(t, db, clienteViejo); n != 0 {
		t.Fatalf("la revocación no retiró el grant: vivos=%d", n)
	}
	for _, x := range []struct {
		nombre, id, token string
		viva              bool
	}{
		{"cliente del grupo", herramienta, "rt-herramienta", false},
		{"cliente retirado sin grupo", retirada, "rt-retirada", false},
		{"login web", web, "rt-web", true},
		{"cliente ajeno a la política", ajena, "rt-ajena", true},
		{"otra persona", otraPersona, "rt-otra-persona", true},
		{"cliente revinculado a un grupo vigente", revinculada, "rt-revinculada", true},
	} {
		sesion, refresh := vivasOAuth(t, db, x.id, x.token)
		if sesion != x.viva || refresh != x.viva {
			t.Errorf("%s: sesión=%v refresh=%v, quería %v", x.nombre, sesion, refresh, x.viva)
		}
	}

	// Sin la fila, GoTrue no encuentra el token (400), ni revive al volver.
	if err := s.Conceder(t.Context(), personaUno, "herramienta", "test"); err != nil {
		t.Fatal(err)
	}
	if sesion, refresh := vivasOAuth(t, db, herramienta, "rt-herramienta"); sesion || refresh {
		t.Fatalf("la sesión revocada revivió con la membresía: sesión=%v refresh=%v", sesion, refresh)
	}
}

// Una renovación de GoTrue bloquea la sesión (FindSessionByID con forUpdate) y
// después, en su UPDATE, el estado de consentimiento. Revocar cierra la sesión
// antes de tomar ese estado: espera al refresh en vez de interbloquearse con
// él, y la sesión cae igualmente.
func TestRevocarEsperaRefreshEnVueloSinInterbloqueo(t *testing.T) {
	s, db := storeVinculos(t)
	sesionesConTokens(t, db)
	id := sesionOAuth(t, db, personaUno, clienteViejo, "rt-en-vuelo")
	proveedor, err := pgx.ConnectConfig(t.Context(), db.Config().ConnConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer proveedor.Close(context.Background())
	if _, err := proveedor.Exec(t.Context(), "set role supabase_auth_admin"); err != nil {
		t.Fatal(err)
	}
	tx, err := proveedor.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	var bloqueada string
	if err := tx.QueryRow(t.Context(), `select id::text from auth.sessions where id=$1 for update skip locked`, id).Scan(&bloqueada); err != nil {
		t.Fatal(err)
	}
	fin := make(chan error, 1)
	go func() { fin <- s.Revocar(t.Context(), personaUno, "herramienta") }()
	esperarBloqueoMembresia(t, db, "delete from")
	if _, err := tx.Exec(t.Context(), `update auth.sessions set oauth_client_id=oauth_client_id where id=$1`, id); err != nil {
		t.Fatalf("el refresh en vuelo no pudo terminar: %v", err)
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-fin; err != nil {
		t.Fatalf("la revocación no terminó después del refresh: %v", err)
	}
	if sesion, refresh := vivasOAuth(t, db, id, "rt-en-vuelo"); sesion || refresh {
		t.Fatalf("la sesión renovada sobrevivió a la revocación: sesión=%v refresh=%v", sesion, refresh)
	}
	if miembro, err := s.EsMiembro(t.Context(), personaUno, "herramienta"); err != nil || miembro {
		t.Fatalf("la membresía sigue: %v %v", miembro, err)
	}
}

func TestRevocarRepetidoCierraSesionOAuthHistorica(t *testing.T) {
	s, db := storeVinculos(t)
	sesionesConTokens(t, db)
	herramienta := sesionOAuth(t, db, personaUno, clienteViejo, "rt-historica")
	web := sesionOAuth(t, db, personaUno, "", "rt-web")
	// Simula una revocación anterior a 0012: la membresía se fue y la sesión se quedó.
	if _, err := db.Exec(t.Context(), `alter table account.membresias disable trigger account_revoca_consentimiento;
		delete from account.membresias;
		alter table account.membresias enable trigger account_revoca_consentimiento;`); err != nil {
		t.Fatal(err)
	}
	if sesion, refresh := vivasOAuth(t, db, herramienta, "rt-historica"); !sesion || !refresh {
		t.Fatal("el escenario necesita la sesión histórica viva")
	}
	if err := s.Revocar(t.Context(), personaUno, "herramienta"); err != nil {
		t.Fatal(err)
	}
	if sesion, refresh := vivasOAuth(t, db, herramienta, "rt-historica"); sesion || refresh {
		t.Fatalf("repetir la revocación no cerró la sesión histórica: sesión=%v refresh=%v", sesion, refresh)
	}
	if sesion, refresh := vivasOAuth(t, db, web, "rt-web"); !sesion || !refresh {
		t.Fatal("repetir la revocación cerró el login web")
	}
	if err := s.Revocar(t.Context(), personaUno, "herramienta"); err != nil {
		t.Fatal("repetición", err)
	}
}

func TestMigracionCierreSesionesOAuthExigeBootstrap(t *testing.T) {
	sql, err := migraciones.ReadFile("migrations/0012_revocacion_cierra_sesiones_oauth.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		nombre, romper, mensaje string
	}{
		{"sin DELETE", `revoke delete on auth.sessions from account`, "account cannot close provider sessions"},
		{"sin SELECT", `revoke select on auth.sessions from account`, "account cannot close provider sessions"},
		{"RLS sin política", `alter table auth.sessions enable row level security;
			drop policy account_cierra_sesiones on auth.sessions`, "missing provider session policies"},
		{"completo con RLS", `alter table auth.sessions enable row level security`, ""},
	} {
		t.Run(x.nombre, func(t *testing.T) {
			_, db := storeVinculos(t)
			if _, err := db.Exec(t.Context(), x.romper); err != nil {
				t.Fatal(err)
			}
			// Como en `account migrar`: account_migrator no ve el esquema auth.
			cfg := db.Config().ConnConfig.Copy()
			cfg.User, cfg.Password = "account_migrator", "binding-migrate-test-only"
			migrator, err := pgx.ConnectConfig(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer migrator.Close(context.Background())
			_, err = migrator.Exec(t.Context(), string(sql))
			if x.mensaje == "" {
				if err != nil {
					t.Fatalf("la migración debe aplicarse con el bootstrap completo: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), x.mensaje) {
				t.Fatalf("quería %q, recibió %v", x.mensaje, err)
			}
		})
	}
}
