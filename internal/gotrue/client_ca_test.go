package gotrue

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func escribirCertPEM(t *testing.T, srv *httptest.Server, nombre string) string {
	t.Helper()
	cert := srv.Certificate()
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	ruta := filepath.Join(t.TempDir(), nombre)
	if err := os.WriteFile(ruta, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return ruta
}

func escribirOtraCA(t *testing.T, nombre string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "Otra CA de prueba"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	ruta := filepath.Join(t.TempDir(), nombre)
	if err := os.WriteFile(ruta, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return ruta
}

func TestNewWithCA(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	caFile := escribirCertPEM(t, srv, "ca.pem")
	c, err := NewWithCA(srv.URL+"/auth/v1", "anon", "", caFile)
	if err != nil {
		t.Fatalf("NewWithCA válido falló: %v", err)
	}
	if err := c.Health(context.Background()); err != nil {
		t.Fatalf("Health contra TLS con CA dedicada falló: %v", err)
	}

	otraCA := escribirOtraCA(t, "otra.pem")
	cMal, err := NewWithCA(srv.URL+"/auth/v1", "anon", "", otraCA)
	if err != nil {
		t.Fatalf("NewWithCA con otra CA válida falló al construir: %v", err)
	}
	if err := cMal.Health(context.Background()); err == nil {
		t.Fatal("Health debía rechazar certificado fuera de la CA dedicada")
	}

	invalido := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(invalido, []byte("no-es-un-pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewWithCA(srv.URL+"/auth/v1", "anon", "", invalido); err == nil {
		t.Fatal("PEM corrupto debía devolver error")
	}
	if _, err := NewWithCA(srv.URL+"/auth/v1", "anon", "", filepath.Join(t.TempDir(), "ausente.pem")); err == nil {
		t.Fatal("CA inexistente debía devolver error")
	}
}
