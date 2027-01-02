package store

import (
	"errors"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func codigoPG(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

// Del catálogo salen el selector de apps y los orígenes CORS con credenciales de
// /api/session. El rol de la app solo vincula clientes OAuth (cliente_id): no
// puede reescribir la url, ni a un dominio ajeno ni a uno propio, ni el resto.
func TestGruposRolAppSoloCambiaClienteID(t *testing.T) {
	s, _ := storeVinculos(t)
	ctx := t.Context()
	for _, orden := range []string{
		`update account.grupos set url='https://evil.example' where nombre='otra'`,
		`update account.grupos set url='https://docdrop.kaicorplabs.com' where nombre='otra'`,
		`update account.grupos set titulo='Otra', descripcion='x' where nombre='otra'`,
		`update account.grupos set solicitable=false, orden=1 where nombre='otra'`,
	} {
		if _, err := s.pool.Exec(ctx, orden); codigoPG(err) != "42501" {
			t.Fatalf("%s: quería 42501 (sin permiso), obtuve %v", orden, err)
		}
	}
	if _, err := s.pool.Exec(ctx, `update account.grupos set cliente_id=null where nombre='otra'`); err != nil {
		t.Fatalf("cliente_id debe seguir siendo escribible por la app: %v", err)
	}
}

// Ni siquiera el dueño puede guardar una url que no sea https://<nombre>.kaicorplabs.com.
func TestGruposURLSoloHTTPSDeKaicorplabs(t *testing.T) {
	s, db := storeVinculos(t)
	ctx := t.Context()
	for _, u := range []string{
		"https://evil.example", "https://kaicorplabs.com.evil.example", "https://evilkaicorplabs.com",
		"https://kaicorplabs.com", "http://docdrop.kaicorplabs.com", "https://docdrop.kaicorplabs.com/",
		"https://docdrop.kaicorplabs.com:8443", "https://user@docdrop.kaicorplabs.com", "javascript:alert(1)",
	} {
		if _, err := db.Exec(ctx, `update account.grupos set url=$1 where nombre='otra'`, u); codigoPG(err) != "23514" {
			t.Fatalf("%q: quería 23514 (check), obtuve %v", u, err)
		}
	}
	for _, u := range []string{"", "https://docdrop.kaicorplabs.com", "https://a-b.c.kaicorplabs.com"} {
		if _, err := db.Exec(ctx, `update account.grupos set url=$1 where nombre='otra'`, u); err != nil {
			t.Fatalf("%q debe valer: %v", u, err)
		}
	}

	t.Run("plantilla de instalación", func(t *testing.T) {
		plantilla, err := os.ReadFile("../../db/grupos.example.sql")
		if err != nil {
			t.Fatal(err)
		}
		cargar := func() {
			t.Helper()
			tx, err := db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if _, err := tx.Exec(ctx, `set local role account_migrator`); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, string(plantilla)); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
		cargar()
		if err := s.ValidarGrupoAdministrador(ctx, "account-admin"); err != nil {
			t.Fatal(err)
		}
		for _, nombre := range []string{"files", "notes"} {
			g, err := s.Grupo(ctx, nombre)
			if err != nil || g.Tipo != TipoGrupoHerramienta || !g.Solicitable || g.Host() == "" || g.ClienteID != "" {
				t.Fatalf("herramienta %s incorrecta: %+v, %v", nombre, g, err)
			}
		}

		// Repetir la plantilla no debe volver a abrir las solicitudes.
		if _, err := db.Exec(ctx, `update account.grupos set solicitable=false where nombre='files'`); err != nil {
			t.Fatal(err)
		}
		cargar()
		if g, err := s.Grupo(ctx, "files"); err != nil || g.Solicitable {
			t.Fatalf("se perdió la configuración previa de files: %+v, %v", g, err)
		}
	})
}
