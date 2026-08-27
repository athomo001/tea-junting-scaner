package scanner

import (
	"context"
	"net"
	"strconv"
	"time"
)

// DefaultPrefilterTimeout es el timeout por defecto del connect-scan TCP —
// spec/05-reglas-de-negocio.md, "Timeouts y concurrencia".
const DefaultPrefilterTimeout = 250 * time.Millisecond

// PuertoAbierto intenta un TCP connect corto contra ip:puerto — true si
// conecta dentro de timeout, false si falla, es rechazado o expira (puerto
// cerrado/filtrado). Es el pre-filtro obligatorio antes de cualquier
// fingerprint HTTP (spec/05-reglas-de-negocio.md, "Pre-filtro obligatorio
// antes de HTTP"): ningún IP:puerto llega a httpprobe.go sin pasar antes por
// acá. ip debe ser una dirección IP literal, no un hostname — la garantía de
// "dial pinned, nunca vuelve a resolver" (SSRF/DNS-rebinding, spec/05) es
// arquitectónica: internal/runner solo llama a esta función con la IP ya
// validada de un Asset, nunca con su hostname.
func PuertoAbierto(ctx context.Context, ip string, puerto int, timeout time.Duration) bool {
	dialer := &net.Dialer{Timeout: timeout}
	addr := net.JoinHostPort(ip, strconv.Itoa(puerto))
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}
