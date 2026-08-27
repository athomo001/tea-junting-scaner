package cli

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestExecuteHealthcheck_ServidorRespondiendo_DevuelveNil(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/targets" {
			t.Errorf("path = %q, se esperaba /api/v1/targets", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	_, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	var stdout, stderr bytes.Buffer
	if err := ExecuteHealthcheck([]string{"--port", portStr}, &stdout, &stderr); err != nil {
		t.Fatalf("ExecuteHealthcheck: %v", err)
	}
}

func TestExecuteHealthcheck_ServidorCaido_DevuelveError(t *testing.T) {
	// Un puerto donde no hay nada escuchando — la conexión debe fallar.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	srv.Close()

	var stdout, stderr bytes.Buffer
	if err := ExecuteHealthcheck([]string{"--port", portStr}, &stdout, &stderr); err == nil {
		t.Fatal("se esperaba error con el servidor caído")
	}
}

func TestExecuteHealthcheck_Status500_DevuelveError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())

	var stdout, stderr bytes.Buffer
	if err := ExecuteHealthcheck([]string{"--port", portStr}, &stdout, &stderr); err == nil {
		t.Fatal("se esperaba error con status 500")
	}
}
