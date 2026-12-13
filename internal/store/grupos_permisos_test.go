package store

import (
	"errors"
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
	_, db := storeVinculos(t)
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
}
