package store

import (
	"testing"
)

func TestSesionHerramientaActiva(t *testing.T) {
	s, db := storeVinculos(t)
	ctx := t.Context()
	const first = "00000000-0000-4000-8000-000000000101"
	const next = "00000000-0000-4000-8000-000000000102"
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`alter table auth.sessions add column created_at timestamptz default now(), add column id uuid, add column not_after timestamptz;
       alter table auth.users add column banned_until timestamptz, add column deleted_at timestamptz, add column email_confirmed_at timestamptz default now();
       alter table auth.oauth_clients add column deleted_at timestamptz;`)
	exec("insert into auth.users(id) values($1) on conflict do nothing", personaUno)
	exec("insert into auth.oauth_clients(id) values($1) on conflict do nothing", clienteViejo)
	exec("insert into auth.sessions(id,user_id,oauth_client_id) values($1,$2,$3)", first, personaUno, clienteViejo)
	check := func(group, client, user, sid string, want bool) {
		t.Helper()
		got, err := s.SesionHerramientaActiva(ctx, group, client, user, sid)
		if err != nil || got != want {
			t.Fatalf("activa=%t, esperado=%t, error=%v", got, want, err)
		}
	}
	normal := func(sid string, want bool) {
		t.Helper()
		check("herramienta", clienteViejo, personaUno, sid, want)
	}
	normal(first, true)
	normal("", false)
	normal(next, false)
	check("otra", clienteViejo, personaUno, first, false)
	check("herramienta", clienteNuevo, personaUno, first, false)
	check("herramienta", clienteViejo, personaDos, first, false)
	// La segunda sesión comparte cliente y cuenta. Revocarla no cambia la primera.
	exec("insert into auth.sessions(id,user_id,oauth_client_id) values($1,$2,$3)", next, personaUno, clienteViejo)
	normal(next, true)
	exec("delete from auth.sessions where id=$1", next)
	normal(next, false)
	normal("", false)
	normal(first, true)
	for _, x := range []struct{ set, clear string }{
		{"auth.sessions set not_after=now()", "auth.sessions set not_after=null"},
		{"auth.users set banned_until=now()+interval '1 hour'", "auth.users set banned_until=null"},
		{"auth.users set deleted_at=now()", "auth.users set deleted_at=null"},
		{"auth.users set email_confirmed_at=null", "auth.users set email_confirmed_at=now()"},
		{"auth.oauth_clients set deleted_at=now()", "auth.oauth_clients set deleted_at=null"},
	} {
		exec("update " + x.set)
		normal(first, false)
		normal("", false)
		exec("update " + x.clear)
		normal(first, true)
	}
	// El cierre administrativo sigue cortando si sobreviviera la fila de GoTrue.
	exec("insert into account.cortes_credencial(user_id,no_antes,sesiones_no_antes) values($1,0,floor(extract(epoch from now())))", personaUno)
	normal(first, false)
	normal("", false)
	exec("update account.cortes_credencial set no_antes=sesiones_no_antes,sesiones_no_antes=0")
	normal(first, false)
	exec("delete from account.cortes_credencial")
	normal(first, true)
	exec("delete from account.membresias where user_id=$1", personaUno)
	normal(first, false)
	exec("insert into account.membresias(user_id,grupo,por) values($1,'herramienta','test')", personaUno)
	exec("insert into auth.sessions(id,user_id,oauth_client_id) values($1,$2,$3)", next, personaUno, clienteViejo)
	normal(next, true)
	normal(first, false)
	normal("", false)
}
