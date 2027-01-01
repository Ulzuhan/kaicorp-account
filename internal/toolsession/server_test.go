package toolsession

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type readerFunc func(context.Context, string, string, string, string) (bool, error)

func (f readerFunc) SesionHerramientaActiva(ctx context.Context, g, c, u, s string) (bool, error) {
	return f(ctx, g, c, u, s)
}

const client = "11111111-1111-4111-a111-111111111111"
const subject = "22222222-2222-4222-a222-222222222222"
const sid = "33333333-3333-4333-a333-333333333333"
const body = `{"client":"` + client + `","subject":"` + subject + `","session":"` + sid + `"}`

func TestConsultaMinima(t *testing.T) {
	n := 0
	var failure error
	var active bool
	rd := readerFunc(func(ctx context.Context, g, c, u, s string) (bool, error) {
		n++
		if _, ok := ctx.Deadline(); !ok || g != "docdrop" || c != client || u != subject || s != sid {
			t.Error("argumentos inválidos")
		}
		return active, failure
	})
	v := verifier{reader: rd, group: "docdrop", slots: make(chan struct{}, 1)}
	request := func(b string, change func(*http.Request), code int, text string) {
		t.Helper()
		r := httptest.NewRequest("POST", "/v1/check", strings.NewReader(b))
		r.Host = "account.local"
		r.Header.Set("Content-Type", "application/json")
		if change != nil {
			change(r)
		}
		w := httptest.NewRecorder()
		v.ServeHTTP(w, r)
		if w.Code != code || w.Body.String() != text || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("respuesta %d %q", w.Code, w.Body.String())
		}
	}
	for _, b := range []string{"", body + "{}", strings.Replace(body, client, "unknown", 1), strings.Replace(body, subject, "", 1), strings.Replace(body, sid, "changed", 1), strings.Replace(body, "}", `,"email":"x"}`, 1), strings.Repeat(" ", 550) + body} {
		request(b, nil, 400, "")
	}
	for _, change := range []func(*http.Request){
		func(r *http.Request) { r.Method = "GET" }, func(r *http.Request) { r.Host = "account.example" },
		func(r *http.Request) { r.Header.Set("Cookie", "example=x") }, func(r *http.Request) { r.Header.Set("Authorization", "Bearer example") },
		func(r *http.Request) { r.Header.Set("Origin", "https://example.invalid") }, func(r *http.Request) { r.RequestURI += "?x=1" },
	} {
		request(body, change, 400, "")
	}
	old := strings.Replace(body, sid, "", 1)
	const denied = `{"active":false}`
	request(old, nil, 400, "")
	request(strings.Replace(old, "}", `,"issued_ms":1700000000000}`, 1), nil, 400, "")
	if n != 0 {
		t.Fatal("no debe consultar la base")
	}
	request(body, nil, 200, denied)
	active = true
	request(body, nil, 200, `{"active":true}`)
	failure = errors.New("private cause")
	request(body, nil, 503, "")
	if n != 3 {
		t.Fatal("no debe reutilizar decisiones anteriores")
	}
}

func TestCanalesSeparados(t *testing.T) {
	path, err := os.MkdirTemp("/tmp", "ks-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(path)
	dir, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	rd := readerFunc(func(_ context.Context, g, c, u, s string) (bool, error) {
		return g == "tabup" && c == client && u == subject && s == sid, nil
	})
	onError := func(err error) { t.Errorf("servicio: %v", err) }
	ss, err := Start(rd, dir, "", onError)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Shutdown(t.Context())
	if _, e := Start(rd, dir, "", onError); e == nil {
		t.Fatal("sustituyó un servicio activo")
	}
	for _, group := range []string{"docdrop", "secretdrop", "pixelforge", "tabup", "trippanel"} {
		sock := filepath.Join(dir, group, "check.sock")
		st, e := os.Lstat(sock)
		if e != nil || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm() != 0600 {
			t.Fatal("socket sin aislamiento")
		}
		h := http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}}}
		resp, e := h.Post("http://account.local/v1/check", "application/json", strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		data, e := io.ReadAll(resp.Body)
		resp.Body.Close()
		if e != nil || resp.StatusCode != 200 || (string(data) == `{"active":true}`) != (group == "tabup") {
			t.Fatalf("%s: respuesta incorrecta", group)
		}
	}
}

func TestDirectorioPrivado(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := Start(nil, dir, "", nil); err == nil {
		t.Fatal("aceptó un directorio compartido")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, filepath.Join(dir, "docdrop")); err != nil {
		t.Fatal(err)
	}
	if _, err := Start(nil, dir, "", nil); err == nil {
		t.Fatal("siguió un enlace")
	}
}

// Una solicitud que abandona la cola no abre otra consulta. Las plazas
// son compartidas por los cinco canales y deben volver al terminar.
func TestPresionConsulta(t *testing.T) {
	slots := make(chan struct{}, 4)
	var called int
	verify := verifier{group: "docdrop", slots: slots, reader: readerFunc(func(ctx context.Context, g, c, u, s string) (bool, error) {
		called++
		if len(slots) != 4 {
			t.Fatal("consulta sin reserva")
		}
		return true, nil
	})}
	for range cap(slots) {
		slots <- struct{}{}
	}
	call := func(ctx context.Context) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(ctx, "POST", "/v1/check", strings.NewReader(body))
		r.Host = "account.local"
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		verify.ServeHTTP(w, r)
		return w
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if w := call(ctx); w.Code != 503 || w.Body.Len() != 0 || called != 0 || len(slots) != 4 {
		t.Fatal("petición cancelada")
	}
	<-slots
	if w := call(t.Context()); w.Code != 200 || w.Body.String() != `{"active":true}` || called != 1 || len(slots) != 3 {
		t.Fatal("plaza retenida")
	}
}

func TestGruposExplicitos(t *testing.T) {
	for _, value := range []string{"docdrop", "otro=400", "docdrop=400,docdrop=401", "docdrop=0", "tabup=65534", "secretdrop=-1", "pixelforge=01", "trippanel=2,"} {
		if _, err := groupIDs(value); err == nil {
			t.Errorf("grupo no válido aceptado: %q", value)
		}
	}
	ids, err := groupIDs("docdrop=1000,trippanel=1000,secretdrop=10000,pixelforge=10000")
	if err != nil || len(ids) != 5 || ids["tabup"] != 0 || ids["trippanel"] != 1000 || ids["secretdrop"] != 10000 {
		t.Fatal("configuración de grupos no válida")
	}
	if _, err = Start(nil, "", "docdrop=1000", nil); err == nil {
		t.Fatal("activación parcial sin raíz privada")
	}
}

func TestSocketGrupoHeredado(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "kg-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	dir, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(dir, "docdrop")
	if _, err := socket(child, 72); err == nil {
		t.Fatal("creó por sí solo el directorio compartido")
	}
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	gid := uint32(os.Getegid())
	for _, mode := range []os.FileMode{0710, os.ModeSetgid | 0711, os.ModeSetgid | 0730, os.ModeSetgid | 0750, 0777} {
		if err := os.Chmod(child, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := socket(child, gid); err == nil {
			t.Fatal("aceptó permisos distintos a los previstos")
		}
	}
	if err := os.Chmod(child, os.ModeSetgid|0710); err != nil {
		t.Fatal(err)
	}
	if _, err := socket(child, 0); err == nil {
		t.Fatal("abrió un grupo sin configurarlo")
	}
	st, err := os.Stat(child)
	if err != nil {
		t.Fatal(err)
	}
	// Si el sistema de archivos no conserva setgid o hereda otro grupo,
	// la única respuesta válida es rechazar esa configuración.
	if st.Mode()&os.ModeSetgid == 0 || !ownedByServer(st, gid) {
		if _, err := socket(child, gid); err == nil {
			t.Fatal("aceptó un directorio que no puede heredar el grupo")
		}
		return
	}
	if _, err := socket(child, gid+1); err == nil {
		t.Fatal("aceptó otro grupo")
	}
	// En CI como root el grupo 0 está reservado para el canal privado.
	if gid == 0 || gid >= 65534 {
		return
	}
	for i := 0; i < 2; i++ {
		ln, err := socket(child, gid)
		if err != nil {
			t.Fatal(err)
		}
		st, err := os.Lstat(filepath.Join(child, "check.sock"))
		ln.Close()
		if err != nil || st.Mode() != os.ModeSocket|0620 || !ownedByServer(st, gid) {
			t.Fatal("permisos del canal de grupo no válidos")
		}
	}
}
