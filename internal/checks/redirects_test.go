package checks_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"tjscan/internal/checks"
	"tjscan/internal/domain"
)

func TestCheckCadenaRedirects_SinRedirect_NoGeneraNada(t *testing.T) {
	signals := checks.CheckCadenaRedirects(context.Background(), "127.0.0.1", 80, "", "http", 200, http.Header{}, "http://127.0.0.1/", cfgDePrueba())
	if signals != nil {
		t.Errorf("esperaba nil sin redirect, obtuve %+v", signals)
	}
}

func TestCheckCadenaRedirects_RedirectSinLocation_NoGeneraNada(t *testing.T) {
	signals := checks.CheckCadenaRedirects(context.Background(), "127.0.0.1", 80, "", "http", 301, http.Header{}, "http://127.0.0.1/", cfgDePrueba())
	if signals != nil {
		t.Errorf("esperaba nil sin Location, obtuve %+v", signals)
	}
}

func TestCheckCadenaRedirects_SaltoDirectoAHTTPS_NoGeneraSenal(t *testing.T) {
	// El segundo salto (https contra un server que solo habla HTTP plano)
	// va a fallar al conectar, pero la clasificación se basa en el esquema
	// que declaró el Location, no en si el request se pudo completar — acá
	// lo importante es que el ÚNICO salto posterior ya es https, así que no
	// hay señal que generar.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	headers := http.Header{"Location": []string{fmt.Sprintf("https://%s/", ip)}}
	signals := checks.CheckCadenaRedirects(context.Background(), ip, puerto, "", "http", 301, headers,
		fmt.Sprintf("http://%s:%d/", ip, puerto), cfgDePrueba())

	if signals != nil {
		t.Errorf("esperaba nil (upgrade directo a https), obtuve %+v", signals)
	}
}

func TestCheckCadenaRedirects_HTTPIntermedioAntesDeTerminar_GeneraSenalBaja(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK) // el segundo salto ya no redirige más
	}))
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	headers := http.Header{"Location": []string{fmt.Sprintf("http://%s:%d/paso2", ip, puerto)}}
	signals := checks.CheckCadenaRedirects(context.Background(), ip, puerto, "", "http", 301, headers,
		fmt.Sprintf("http://%s:%d/", ip, puerto), cfgDePrueba())

	if len(signals) != 1 {
		t.Fatalf("signals = %+v, se esperaba 1", signals)
	}
	if signals[0].Severity != domain.SeverityLow || signals[0].Category != domain.SignalCategoryHeaders {
		t.Errorf("signal mal formada: %+v", signals[0])
	}
	if !strings.Contains(signals[0].Title, "contiene HTTP") {
		t.Errorf("title = %q, se esperaba mencionar \"contiene HTTP\"", signals[0].Title)
	}
}

func TestCheckCadenaRedirects_DowngradeDeHTTPSAHTTP_GeneraSenalMedia(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	headers := http.Header{"Location": []string{fmt.Sprintf("http://%s:%d/inseguro", ip, puerto)}}
	signals := checks.CheckCadenaRedirects(context.Background(), ip, puerto, "", "https", 301, headers,
		fmt.Sprintf("https://%s:%d/", ip, puerto), cfgDePrueba())

	if len(signals) != 1 {
		t.Fatalf("signals = %+v, se esperaba 1", signals)
	}
	if signals[0].Severity != domain.SeverityMedium {
		t.Errorf("severity = %s, se esperaba medium", signals[0].Severity)
	}
	if !strings.Contains(signals[0].Title, "vuelve a HTTP") {
		t.Errorf("title = %q, se esperaba mencionar el downgrade", signals[0].Title)
	}
}

func TestCheckCadenaRedirects_LocationAHostDistinto_SeDetieneSinConectar(t *testing.T) {
	headers := http.Header{"Location": []string{"http://otro-dominio.ejemplo/"}}
	signals := checks.CheckCadenaRedirects(context.Background(), "127.0.0.1", 1, "miobjetivo.cl", "http", 301, headers,
		"http://miobjetivo.cl/", cfgDePrueba())

	// El salto final es http (el de otro-dominio.ejemplo), así que igual
	// cuenta como "contiene HTTP" — lo que valida este test es que no
	// haga falta que el puerto 1 (nadie escucha ahí) esté realmente
	// disponible: CheckCadenaRedirects no intenta conectar a un host
	// distinto del original.
	if len(signals) != 1 {
		t.Fatalf("signals = %+v, se esperaba 1", signals)
	}
}
