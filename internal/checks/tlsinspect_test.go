package checks_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"tjscan/internal/checks"
	"tjscan/internal/domain"
)

// certDePrueba genera un certificado autofirmado (clave RSA chica, alcanza
// para un test) con el NotAfter y los DNSNames pedidos — nunca se usa un
// certificado real ni se toca ninguna CA real.
func certDePrueba(t *testing.T, notAfter time.Time, dnsNames []string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	clave, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	plantilla := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "prueba.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		DNSNames:     dnsNames,
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	raw, err := x509.CreateCertificate(rand.Reader, &plantilla, &plantilla, &clave.PublicKey, clave)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: clave}, cert
}

func TestCheckCertificado_VencidoGeneraSenalAlta(t *testing.T) {
	_, cert := certDePrueba(t, time.Now().Add(-24*time.Hour), nil)
	ahora := time.Now()

	signals, _ := checks.CheckCertificado(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}, ahora)

	if !tieneTitulo(signals, "Certificado TLS vencido") {
		t.Errorf("esperaba señal de certificado vencido, signals=%+v", signals)
	}
	for _, s := range signals {
		if s.Title == "Certificado TLS vencido" && s.Severity != domain.SeverityHigh {
			t.Errorf("severity = %s, esperaba high", s.Severity)
		}
	}
}

func TestCheckCertificado_VencidoHaceMenosDeUnDia_GeneraSenalAltaNoMedia(t *testing.T) {
	// Caso límite del truncamiento: NotAfter hace 1h da una diferencia
	// negativa entre -1 y 0 días. Con int() (trunca hacia cero) esto daba
	// diasParaExpirar=0, cayendo en la rama "vence en 0 días" (media) en vez
	// de "vencido" (alta) — bug real de downgrade de severidad, corregido
	// usando math.Floor.
	ahora := time.Now()
	_, cert := certDePrueba(t, ahora.Add(-time.Hour), nil)

	signals, _ := checks.CheckCertificado(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}, ahora)

	if !tieneTitulo(signals, "Certificado TLS vencido") {
		t.Errorf("esperaba señal de certificado vencido, signals=%+v", signals)
	}
	for _, s := range signals {
		if s.Title == "Certificado TLS vence en 0 días" {
			t.Errorf("no debería reportar 'vence en 0 días' para un certificado ya vencido, signals=%+v", signals)
		}
		if s.Title == "Certificado TLS vencido" && s.Severity != domain.SeverityHigh {
			t.Errorf("severity = %s, esperaba high", s.Severity)
		}
	}
}

func TestCheckCertificado_VenceProntoGeneraSenalMedia(t *testing.T) {
	// +1h de margen sobre los 10 días: x509 codifica NotAfter con precisión
	// de segundos (UTCTime/GeneralizedTime) — el round-trip por
	// CreateCertificate/ParseCertificate trunca los nanosegundos/fracción de
	// segundo hacia abajo, así que sin este margen el cálculo podía caer
	// unos milisegundos por debajo de 10 días exactos y el truncamiento a
	// entero de CheckCertificado daba 9, no 10.
	ahora := time.Now()
	_, cert := certDePrueba(t, ahora.Add(10*24*time.Hour+time.Hour), nil)

	signals, _ := checks.CheckCertificado(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}, ahora)

	encontrada := false
	for _, s := range signals {
		if s.Title == "Certificado TLS vence en 10 días" {
			encontrada = true
			if s.Severity != domain.SeverityMedium {
				t.Errorf("severity = %s, esperaba medium", s.Severity)
			}
		}
	}
	if !encontrada {
		t.Errorf("esperaba señal de vencimiento próximo, signals=%+v", signals)
	}
}

func TestCheckCertificado_VigenciaLarga_NoGeneraSenalDeVencimiento(t *testing.T) {
	_, cert := certDePrueba(t, time.Now().Add(300*24*time.Hour), nil)

	signals, _ := checks.CheckCertificado(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}, time.Now())

	for _, s := range signals {
		if s.Title == "Certificado TLS vencido" || s.Title == "Certificado TLS vence en 300 días" {
			t.Errorf("no debería reportar vencimiento con 300 días de vigencia, signals=%+v", signals)
		}
	}
}

func TestCheckCertificado_Autofirmado_GeneraSenal(t *testing.T) {
	_, cert := certDePrueba(t, time.Now().Add(300*24*time.Hour), nil)

	signals, _ := checks.CheckCertificado(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}, time.Now())

	if !tieneTitulo(signals, "Certificado TLS autofirmado") {
		t.Errorf("esperaba señal de autofirmado, signals=%+v", signals)
	}
}

func TestCheckCertificado_DevuelveLosSANs(t *testing.T) {
	_, cert := certDePrueba(t, time.Now().Add(300*24*time.Hour), []string{"app.ejemplo.com", "api.ejemplo.com"})

	_, sans := checks.CheckCertificado(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}, time.Now())

	if len(sans) != 2 || sans[0] != "app.ejemplo.com" || sans[1] != "api.ejemplo.com" {
		t.Errorf("sans = %v, esperaba [app.ejemplo.com api.ejemplo.com]", sans)
	}
}

func TestCheckCertificado_SinURLDeRevocacion_GeneraSenal(t *testing.T) {
	_, cert := certDePrueba(t, time.Now().Add(300*24*time.Hour), nil)

	signals, _ := checks.CheckCertificado(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}, time.Now())

	if !tieneTitulo(signals, "Certificado sin mecanismo de revocación (sin URL de CRL ni OCSP)") {
		t.Errorf("esperaba señal de falta de revocación (certDePrueba no fija OCSPServer/CRLDistributionPoints), signals=%+v", signals)
	}
}

func TestCheckCertificado_VigenciaExcedeLimiteCABForum_GeneraSenal(t *testing.T) {
	ahora := time.Now()
	// certDePrueba fija NotBefore en ahora-1h, así que NotAfter a 400 días
	// da una vigencia de ~400 días, por encima del límite de 398.
	_, cert := certDePrueba(t, ahora.Add(400*24*time.Hour), nil)

	signals, _ := checks.CheckCertificado(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}, ahora)

	encontrada := false
	for _, s := range signals {
		if strings.Contains(s.Title, "excede el límite del CA/Browser Forum") {
			encontrada = true
			if s.Severity != domain.SeverityLow {
				t.Errorf("severity = %s, se esperaba low", s.Severity)
			}
		}
	}
	if !encontrada {
		t.Errorf("esperaba señal de vigencia excesiva, signals=%+v", signals)
	}
}

func TestCheckCertificado_VigenciaDentroDelLimiteCABForum_NoGeneraSenal(t *testing.T) {
	ahora := time.Now()
	_, cert := certDePrueba(t, ahora.Add(300*24*time.Hour), nil)

	signals, _ := checks.CheckCertificado(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}, ahora)

	for _, s := range signals {
		if strings.Contains(s.Title, "excede el límite del CA/Browser Forum") {
			t.Errorf("no debería reportar vigencia excesiva con ~300 días de vigencia, signals=%+v", signals)
		}
	}
}

func TestCheckCertificado_SinConnectionState_NoGeneraNada(t *testing.T) {
	signals, sans := checks.CheckCertificado(nil, time.Now())
	if signals != nil || sans != nil {
		t.Errorf("esperaba nil/nil, obtuve %+v / %+v", signals, sans)
	}
}

// listenerTLSDePrueba levanta un listener TLS en loopback con minVersion
// configurable del lado servidor — usado para los tests de
// CheckVersionesTLS/CalcularFingerprintTLS, que sí hacen su propio I/O.
func listenerTLSDePrueba(t *testing.T, minVersion uint16) (net.Listener, string, int) {
	t.Helper()
	certTLS, _ := certDePrueba(t, time.Now().Add(300*24*time.Hour), nil)
	cfg := &tls.Config{Certificates: []tls.Certificate{certTLS}, MinVersion: minVersion}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				tls.Server(conn, cfg).Handshake()
			}()
		}
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("Atoi(%q): %v", portStr, err)
	}
	return ln, host, port
}

func TestCheckVersionesTLS_ServidorSoloTLS12Plus_InventarioSinDebiles(t *testing.T) {
	_, ip, puerto := listenerTLSDePrueba(t, tls.VersionTLS12)

	deps := checks.TLSActivoDeps{IP: ip, Puerto: puerto}
	signals := checks.CheckVersionesTLS(context.Background(), deps)

	if len(signals) != 1 {
		t.Fatalf("signals = %+v, se esperaba 1 (el inventario, aunque no haya nada débil)", signals)
	}
	sig := signals[0]
	if sig.Category != domain.SignalCategoryTLS || sig.Passive {
		t.Errorf("signal mal formada: %+v", sig)
	}
	if sig.Severity != domain.SeverityInfo {
		t.Errorf("severity = %s, se esperaba info (solo acepta 1.2/1.3)", sig.Severity)
	}
	if !strings.Contains(sig.Title, "TLS 1.2") || !strings.Contains(sig.Title, "TLS 1.3") {
		t.Errorf("title = %q, se esperaba que liste TLS 1.2 y TLS 1.3", sig.Title)
	}
	if strings.Contains(sig.Title, "TLS 1.0") || strings.Contains(sig.Title, "TLS 1.1") {
		t.Errorf("title = %q, no debería listar 1.0/1.1 contra un servidor que los rechaza", sig.Title)
	}
}

func TestCheckVersionesTLS_ServidorAceptaTLS10_SeveridadAltaYListaTodas(t *testing.T) {
	_, ip, puerto := listenerTLSDePrueba(t, tls.VersionTLS10)

	deps := checks.TLSActivoDeps{IP: ip, Puerto: puerto}
	signals := checks.CheckVersionesTLS(context.Background(), deps)

	if len(signals) != 1 {
		t.Fatalf("signals = %+v, se esperaba 1", signals)
	}
	sig := signals[0]
	if sig.Category != domain.SignalCategoryTLS || sig.Passive {
		t.Errorf("signal mal formada: %+v", sig)
	}
	if sig.Severity != domain.SeverityHigh {
		t.Errorf("severity = %s, se esperaba high (acepta TLS 1.0)", sig.Severity)
	}
	for _, v := range []string{"TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"} {
		if !strings.Contains(sig.Title, v) {
			t.Errorf("title = %q, se esperaba que incluya %s (el servidor de prueba acepta todo desde 1.0)", sig.Title, v)
		}
	}
}

// listenerTLSConCifradosDePrueba es como listenerTLSDePrueba pero fija los
// cipher suites ofrecidos por el servidor — necesario para CheckPFS: un
// tls.Config sin CipherSuites explícito (el que usa listenerTLSDePrueba) ya
// excluye los cifrados sin PFS por defecto (son parte de
// tls.InsecureCipherSuites(), no de la lista "segura" que crypto/tls ofrece
// sin configuración explícita), así que nunca alcanzaría a probar el caso
// "servidor vulnerable".
func listenerTLSConCifradosDePrueba(t *testing.T, cipherSuites []uint16) (string, int) {
	t.Helper()
	certTLS, _ := certDePrueba(t, time.Now().Add(300*24*time.Hour), nil)
	cfg := &tls.Config{
		Certificates: []tls.Certificate{certTLS},
		MinVersion:   tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		CipherSuites: cipherSuites,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				tls.Server(conn, cfg).Handshake()
			}()
		}
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("Atoi(%q): %v", portStr, err)
	}
	return host, port
}

func TestCheckPFS_ServidorSoloOfreceCifradosSinPFS_GeneraSenal(t *testing.T) {
	ip, puerto := listenerTLSConCifradosDePrueba(t, []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256})

	deps := checks.TLSActivoDeps{IP: ip, Puerto: puerto}
	signals := checks.CheckPFS(context.Background(), deps)

	if len(signals) != 1 {
		t.Fatalf("signals = %+v, se esperaba 1", signals)
	}
	if signals[0].Category != domain.SignalCategoryTLS || signals[0].Passive {
		t.Errorf("signal mal formada: %+v", signals[0])
	}
}

func TestCheckPFS_ServidorSoloOfreceCifradosConPFS_NoGeneraSenal(t *testing.T) {
	_, ip, puerto := listenerTLSDePrueba(t, tls.VersionTLS12)

	deps := checks.TLSActivoDeps{IP: ip, Puerto: puerto}
	signals := checks.CheckPFS(context.Background(), deps)

	if len(signals) != 0 {
		t.Errorf("esperaba 0 señales contra un servidor que solo ofrece cifrados con PFS (el default de crypto/tls), obtuve %+v", signals)
	}
}

func TestCalcularFingerprintTLS_EsDeterministicoParaElMismoServidor(t *testing.T) {
	_, ip, puerto := listenerTLSDePrueba(t, tls.VersionTLS12)
	deps := checks.TLSActivoDeps{IP: ip, Puerto: puerto}

	s1 := checks.CalcularFingerprintTLS(context.Background(), deps)
	s2 := checks.CalcularFingerprintTLS(context.Background(), deps)

	var d1, d2 map[string]string
	json.Unmarshal(s1.Detail, &d1)
	json.Unmarshal(s2.Detail, &d2)

	if d1["fingerprint"] == "" {
		t.Fatal("fingerprint vacío")
	}
	if d1["fingerprint"] != d2["fingerprint"] {
		t.Errorf("el fingerprint debería ser el mismo entre dos corridas contra el mismo servidor: %q != %q", d1["fingerprint"], d2["fingerprint"])
	}
	if s1.Category != domain.SignalCategoryTLS || s1.Severity != domain.SeverityInfo {
		t.Errorf("signal mal formada: %+v", s1)
	}
}
