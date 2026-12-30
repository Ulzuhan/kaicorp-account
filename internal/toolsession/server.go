// Package toolsession consulta una sesión local ya verificada por su herramienta.
// No se monta en el router público. Cada servicio recibe solo su subdirectorio,
// de solo lectura, con un socket Unix privado que fija el grupo del llamante.
package toolsession

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type Reader interface {
	SesionHerramientaActiva(context.Context, string, string, string, string) (bool, error)
}

var uuid = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

type request struct {
	Client  string `json:"client"`
	Subject string `json:"subject"`
	Session string `json:"session"`
}

type verifier struct {
	reader Reader
	group  string
	slots  chan struct{}
}

func (v verifier) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "POST" || r.RequestURI != "/v1/check" || r.Host != "account.local" ||
		r.Header.Get("Content-Type") != "application/json" || r.ContentLength <= 0 || r.ContentLength > 512 ||
		r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Origin") != "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var q request
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512))
	d.DisallowUnknownFields()
	if d.Decode(&q) != nil || d.Decode(&struct{}{}) != io.EOF || !uuid.MatchString(q.Client) || !uuid.MatchString(q.Subject) || !uuid.MatchString(q.Session) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	ctx, cancel := context.WithTimeout(r.Context(), 800*time.Millisecond)
	defer cancel()
	// Dejar conexiones del pool disponibles para iniciar y revocar sesiones.
	select {
	case v.slots <- struct{}{}:
		defer func() { <-v.slots }()
	case <-ctx.Done():
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ok, err := v.reader.SesionHerramientaActiva(ctx, v.group, q.Client, q.Subject, q.Session)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if ok {
		io.WriteString(w, `{"active":true}`)
	} else {
		io.WriteString(w, `{"active":false}`)
	}
}

type Servers struct{ all []*http.Server }

func (ss *Servers) Shutdown(ctx context.Context) {
	for _, s := range ss.all {
		_ = s.Shutdown(ctx)
	}
}

// La raíz se prepara fuera del contenedor y pertenece al UID de Account.
// No seguir enlaces, abrir puertos ni reemplazar un socket con servicio activo.
func privateDir(p string, gid uint32) error {
	real, err := filepath.EvalSymlinks(p)
	if err != nil || !filepath.IsAbs(p) || real != p || p == "/" {
		return errors.New("ruta de sesiones no válida")
	}
	fi, err := os.Lstat(p)
	mode := os.FileMode(0700)
	if gid != 0 {
		mode = os.ModeSetgid | 0710
	}
	if err != nil || fi.Mode() != os.ModeDir|mode || !ownedByServer(fi, gid) {
		return errors.New("directorio de sesiones sin el propietario, grupo o modo previsto")
	}
	return nil
}

// Un consumidor con otro UID puede recibir acceso solo a su propio canal.
// El operador tiene que declarar el GID y preparar el directorio de antemano.
// Account nunca modifica propietarios, grupos ni permisos de directorios.
func socket(dir string, gid uint32) (net.Listener, error) {
	if gid == 0 {
		if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
			return nil, err
		}
	}
	if err := privateDir(dir, gid); err != nil {
		return nil, err
	}
	p := filepath.Join(dir, "check.sock")
	if fi, err := os.Lstat(p); err == nil {
		if fi.Mode()&os.ModeSocket == 0 || !ownedByServer(fi, gid) {
			return nil, errors.New("ocupada la ruta del socket")
		}
		c, e := net.DialTimeout("unix", p, 200*time.Millisecond)
		if e == nil {
			c.Close()
			return nil, errors.New("otro proceso atiende las sesiones")
		}
		if !errors.Is(e, syscall.ECONNREFUSED) {
			return nil, e
		}
		if err := os.Remove(p); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	ln, err := net.Listen("unix", p)
	if err != nil {
		return nil, err
	}
	fi, statErr := os.Lstat(p)
	if statErr != nil || fi.Mode()&os.ModeSocket == 0 || !ownedByServer(fi, gid) {
		ln.Close()
		return nil, errors.New("el socket no ha heredado el grupo esperado")
	}
	mode := os.FileMode(0600)
	if gid != 0 {
		mode = 0620
	}
	if err = os.Chmod(p, mode); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

var services = [...]string{"docdrop", "secretdrop", "pixelforge", "tabup", "trippanel"}

func groupIDs(config string) (map[string]uint32, error) {
	gids := make(map[string]uint32, len(services))
	for _, name := range services {
		gids[name] = 0
	}
	if config == "" {
		return gids, nil
	}
	for _, pair := range strings.Split(config, ",") {
		name, value, _ := strings.Cut(pair, "=")
		gid, err := strconv.ParseUint(value, 10, 32)
		if previous, ok := gids[name]; !ok || previous != 0 || err != nil || gid == 0 ||
			gid >= 65534 || strconv.FormatUint(gid, 10) != value {
			return nil, errors.New("grupo de acceso a sesiones no válido")
		}
		gids[name] = uint32(gid)
	}
	return gids, nil
}

// Start es opcional en instalaciones sin herramientas locales. Solo acepta
// sesiones con un identificador individual comprobable por el proveedor.
func Start(reader Reader, dir, groups string, onError func(error)) (*Servers, error) {
	ss := &Servers{}
	if dir == "" && groups == "" {
		return ss, nil
	}
	gids, err := groupIDs(groups)
	if err != nil {
		return nil, err
	}
	if err := privateDir(dir, 0); err != nil {
		return nil, err
	}
	slots := make(chan struct{}, 4)
	var listeners []net.Listener
	for _, group := range services {
		ln, err := socket(filepath.Join(dir, group), gids[group])
		if err != nil {
			for _, old := range listeners {
				old.Close()
			}
			return nil, err
		}
		listeners = append(listeners, ln)
		ss.all = append(ss.all, &http.Server{
			Handler: verifier{reader, group, slots}, ReadTimeout: time.Second, WriteTimeout: 2 * time.Second,
			IdleTimeout: 20 * time.Second, MaxHeaderBytes: 2048,
		})
	}
	for i, s := range ss.all {
		ln := listeners[i]
		go func() {
			if err := s.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				onError(err)
			}
		}()
	}
	return ss, nil
}
