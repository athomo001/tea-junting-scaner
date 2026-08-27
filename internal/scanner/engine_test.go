package scanner_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"tjscan/internal/scanner"
)

func TestEscanear_ClasificaPuertosAbiertosYCerrados(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<title>OK</title>"))
	}))
	defer srv.Close()
	ipAbierto, puertoAbierto := ipYPuerto(t, srv.Listener.Addr().String())

	lnCerrado, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	ipCerrado, puertoCerrado := ipYPuerto(t, lnCerrado.Addr().String())
	lnCerrado.Close()

	targets := []scanner.ScanTarget{
		{AssetID: 1, IP: ipAbierto, Puertos: []int{puertoAbierto}},
		{AssetID: 2, IP: ipCerrado, Puertos: []int{puertoCerrado}},
	}
	cfg := scanner.EngineConfig{
		Concurrencia:     4,
		PrefilterTimeout: 500 * time.Millisecond,
		HTTPProbe:        cfgDePrueba(),
	}

	resultados, sinHTTP := scanner.Escanear(context.Background(), targets, cfg)

	if len(resultados) != 1 {
		t.Fatalf("resultados = %+v, se esperaba 1 (solo el asset con el puerto abierto)", resultados)
	}
	if resultados[0].AssetID != 1 {
		t.Errorf("AssetID = %d, se esperaba 1", resultados[0].AssetID)
	}
	if resultados[0].Titulo == nil || *resultados[0].Titulo != "OK" {
		t.Errorf("Titulo = %v, se esperaba OK", resultados[0].Titulo)
	}
	if len(sinHTTP) != 0 {
		t.Errorf("sinHTTP = %+v, se esperaba 0 (el puerto cerrado no debe contarse como \"abierto sin HTTP\")", sinHTTP)
	}
}

// TestEscanear_PuertoAbiertoSinHTTP_QuedaEnListaAparte cubre el caso real
// que antes se perdía en silencio: un puerto que pasa el pre-filtro TCP
// (conecta) pero no habla HTTP — típico de un servicio como SSH/RDP/una base
// de datos (spec/07-superficie-de-amenaza.md sección C). Antes de este
// cambio, escanearUnPuerto colapsaba "cerrado" y "abierto pero no-HTTP" en
// un mismo "no sirvió", perdiendo la evidencia de que el puerto sí estaba
// escuchando.
func TestEscanear_PuertoAbiertoSinHTTP_QuedaEnListaAparte(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			// No habla HTTP: cierra la conexión sin escribir una respuesta
			// válida, como haría un servicio SSH/RDP/de base de datos ante
			// un cliente HTTP.
			conn.Close()
		}
	}()
	ip, puerto := ipYPuerto(t, ln.Addr().String())

	targets := []scanner.ScanTarget{{AssetID: 7, IP: ip, Puertos: []int{puerto}}}
	cfg := scanner.EngineConfig{Concurrencia: 2, PrefilterTimeout: 500 * time.Millisecond, HTTPProbe: cfgDePrueba()}

	resultados, sinHTTP := scanner.Escanear(context.Background(), targets, cfg)

	if len(resultados) != 0 {
		t.Errorf("resultados = %+v, se esperaba 0 (no habla HTTP)", resultados)
	}
	if len(sinHTTP) != 1 || sinHTTP[0] != (scanner.PuertoAbiertoSinHTTP{AssetID: 7, Puerto: puerto}) {
		t.Errorf("sinHTTP = %+v, se esperaba [{AssetID:7 Puerto:%d}]", sinHTTP, puerto)
	}
}

func TestEscanear_VariosPuertosDelMismoAsset(t *testing.T) {
	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<title>uno</title>")) }))
	defer srv1.Close()
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<title>dos</title>")) }))
	defer srv2.Close()

	ip1, p1 := ipYPuerto(t, srv1.Listener.Addr().String())
	_, p2 := ipYPuerto(t, srv2.Listener.Addr().String())
	if ip1 != "127.0.0.1" {
		t.Skip("test asume que ambos httptest.Server escuchan en 127.0.0.1")
	}

	targets := []scanner.ScanTarget{{AssetID: 9, IP: ip1, Puertos: []int{p1, p2}}}
	cfg := scanner.EngineConfig{Concurrencia: 2, PrefilterTimeout: 500 * time.Millisecond, HTTPProbe: cfgDePrueba()}

	resultados, _ := scanner.Escanear(context.Background(), targets, cfg)

	if len(resultados) != 2 {
		t.Fatalf("resultados = %+v, se esperaban 2 (un Finding por puerto)", resultados)
	}
	for _, r := range resultados {
		if r.AssetID != 9 {
			t.Errorf("AssetID = %d, se esperaba 9", r.AssetID)
		}
	}
}

func TestEscanear_ContextoCanceladoNoAgregaTrabajosNuevos(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // ya cancelado antes de arrancar

	targets := []scanner.ScanTarget{{AssetID: 1, IP: ip, Puertos: []int{puerto}}}
	cfg := scanner.EngineConfig{Concurrencia: 2, PrefilterTimeout: 500 * time.Millisecond, HTTPProbe: cfgDePrueba()}

	resultados, _ := scanner.Escanear(ctx, targets, cfg)

	if len(resultados) != 0 {
		t.Errorf("resultados = %+v, se esperaba 0 con el contexto ya cancelado antes de arrancar", resultados)
	}
}

func TestEscanear_HTTPProbeEnCero_UsaDefaultsEnVezDeFallarInstantaneo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<title>ok</title>"))
	}))
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	targets := []scanner.ScanTarget{{AssetID: 1, IP: ip, Puertos: []int{puerto}}}
	// EngineConfig{} armado a mano, sin pasar por runner.Deps.httpProbeConfig()
	// — HTTPProbe queda en su zero value.
	cfg := scanner.EngineConfig{Concurrencia: 2, PrefilterTimeout: 500 * time.Millisecond}

	resultados, _ := scanner.Escanear(context.Background(), targets, cfg)

	if len(resultados) != 1 {
		t.Fatalf("resultados = %+v, se esperaba 1 (HTTPProbe en cero debería usar defaults, no fallar)", resultados)
	}
}

func TestEscanear_SinTargets_DevuelveVacioSinBloquear(t *testing.T) {
	cfg := scanner.EngineConfig{Concurrencia: 4, PrefilterTimeout: 100 * time.Millisecond, HTTPProbe: cfgDePrueba()}

	resultados, _ := scanner.Escanear(context.Background(), nil, cfg)

	if len(resultados) != 0 {
		t.Errorf("resultados = %+v, se esperaba 0", resultados)
	}
}
