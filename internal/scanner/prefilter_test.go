package scanner_test

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"tjscan/internal/scanner"
)

// listenerDePrueba abre un listener TCP en loopback y devuelve su IP/puerto
// — nunca se conecta a un host real (ver spec/02-arquitectura.md, seam de
// scanner/: "listeners locales en loopback con puertos abiertos/cerrados
// conocidos de antemano").
func listenerDePrueba(t *testing.T) (net.Listener, string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("Atoi: %v", err)
	}
	return ln, host, port
}

func TestPuertoAbierto_PuertoEnEscuchaDevuelveTrue(t *testing.T) {
	ln, ip, port := listenerDePrueba(t)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	if !scanner.PuertoAbierto(context.Background(), ip, port, time.Second) {
		t.Errorf("esperaba true para un puerto en escucha")
	}
}

func TestPuertoAbierto_PuertoCerradoDevuelveFalse(t *testing.T) {
	ln, ip, port := listenerDePrueba(t)
	ln.Close() // cierra de inmediato: nadie escucha ahí

	if scanner.PuertoAbierto(context.Background(), ip, port, time.Second) {
		t.Errorf("esperaba false para un puerto cerrado")
	}
}

func TestPuertoAbierto_ContextoCanceladoDevuelveFalse(t *testing.T) {
	ln, ip, port := listenerDePrueba(t)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			conn.Close()
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if scanner.PuertoAbierto(ctx, ip, port, time.Second) {
		t.Errorf("esperaba false con un contexto ya cancelado")
	}
}
