package checks_test

import (
	"net"
	"strconv"
	"testing"
	"time"

	"tjscan/internal/ratelimit"
	"tjscan/internal/scanner"
)

// limiterDePruebaChecks es el Limiter compartido por los tests de este
// paquete que ejercitan I/O contra httptest.Server — mismo criterio que
// limiterDePrueba() en internal/providers.
func limiterDePruebaChecks() *ratelimit.Limiter {
	return ratelimit.New(0, time.Millisecond)
}

// cfgDePrueba son timeouts chicos para no hacer esperar tests reales —
// mismo criterio que su homónimo en internal/scanner.
func cfgDePrueba() scanner.HTTPProbeConfig {
	return scanner.HTTPProbeConfig{ConnTimeout: 2 * time.Second, HeaderTimeout: 2 * time.Second, TotalTimeout: 3 * time.Second}
}

// ipYPuerto separa un "ip:puerto" (ej. el Addr() de un listener de prueba)
// en sus dos partes — mismo criterio que su homónimo en internal/scanner.
func ipYPuerto(t *testing.T, addr string) (string, int) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("Atoi(%q): %v", portStr, err)
	}
	return host, port
}
