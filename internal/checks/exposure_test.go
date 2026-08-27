package checks_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"tjscan/internal/checks"
	"tjscan/internal/domain"
)

func TestGenerarCandidatosBucket_ArmaLosPatronesEsperados(t *testing.T) {
	candidatos := checks.GenerarCandidatosBucket("Ejemplo Corp")

	esperados := map[string]bool{
		"ejemplo-corp": false, "ejemplo-corp-backup": false, "ejemplo-corp-dev": false,
		"ejemplo-corp-static": false, "ejemplo-corp-assets": false, "ejemplo-corp-media": false,
		"www-ejemplo-corp": false,
	}
	for _, c := range candidatos {
		if _, ok := esperados[c]; ok {
			esperados[c] = true
		}
	}
	for nombre, visto := range esperados {
		if !visto {
			t.Errorf("esperaba el candidato %q, candidatos=%v", nombre, candidatos)
		}
	}
}

func TestGenerarCandidatosBucket_NombreVacio_DevuelveNil(t *testing.T) {
	if c := checks.GenerarCandidatosBucket("   "); c != nil {
		t.Errorf("esperaba nil para un nombre vacío, obtuve %v", c)
	}
}

func TestCheckBuckets_ListadoPublico_GeneraSenalAlta(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<?xml version="1.0"?><ListBucketResult><Name>ejemplo-backup</Name></ListBucketResult>`))
	}))
	defer srv.Close()
	privado := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer privado.Close()

	deps := checks.ExposureDeps{
		HTTPClient: srv.Client(), Limiter: limiterDePruebaChecks(),
		S3BaseURLFmt: srv.URL + "?bucket=%s", AzureBaseURLFmt: privado.URL + "?bucket=%s", GCSBaseURLFmt: privado.URL + "?bucket=%s",
	}

	signals := checks.CheckBuckets(context.Background(), deps, "ejemplo")

	encontrada := false
	for _, s := range signals {
		if strings.Contains(s.Title, "público") {
			encontrada = true
			if s.Severity != domain.SeverityHigh || s.Category != domain.SignalCategoryStorage || s.Passive {
				t.Errorf("signal mal formada: %+v", s)
			}
		}
	}
	if !encontrada {
		t.Errorf("esperaba al menos una señal de bucket público, signals=%+v", signals)
	}
}

func TestCheckBuckets_TodoPrivado_NoGeneraSenales(t *testing.T) {
	privado := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer privado.Close()

	deps := checks.ExposureDeps{
		HTTPClient: privado.Client(), Limiter: limiterDePruebaChecks(),
		S3BaseURLFmt: privado.URL + "?b=%s", AzureBaseURLFmt: privado.URL + "?b=%s", GCSBaseURLFmt: privado.URL + "?b=%s",
	}

	signals := checks.CheckBuckets(context.Background(), deps, "ejemplo")

	if len(signals) != 0 {
		t.Errorf("esperaba 0 señales, obtuve %+v", signals)
	}
}

func TestCheckRutasComunes_RutaExpuesta_GeneraSenal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.env" {
			w.Write([]byte("DB_PASSWORD=secreto"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	deps := checks.ExposureDeps{Limiter: limiterDePruebaChecks()}
	signals := checks.CheckRutasComunes(context.Background(), deps, ip, puerto, "", "http", cfgDePrueba())

	encontrada := false
	for _, s := range signals {
		if s.Title == "Ruta expuesta: /.env" {
			encontrada = true
			if s.Severity != domain.SeverityHigh || s.Category != domain.SignalCategoryExposedPaths {
				t.Errorf("signal mal formada: %+v", s)
			}
		}
	}
	if !encontrada {
		t.Errorf("esperaba señal de /.env expuesto, signals=%+v", signals)
	}
}

func TestCheckRutasComunes_ServidorComodin200_DescartaTodoYAvisa(t *testing.T) {
	// Reproduce el falso positivo real: un WAF/bloqueo de bot responde 200
	// con la misma página ("Unauthorized Activity Detected... Case Number:
	// N") para *cualquier* ruta desconocida — sin el canario, esto se
	// reportaba como 4 archivos sensibles "expuestos" distintos.
	pagina := func(caso int) string {
		return fmt.Sprintf("Unauthorized Activity Detected\n\nYou are seeing this page because we have detected unauthorized activity.\n\nCase Number: %d", caso)
	}
	caso := 1000
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		caso++
		w.Write([]byte(pagina(caso)))
	}))
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	deps := checks.ExposureDeps{Limiter: limiterDePruebaChecks()}
	signals := checks.CheckRutasComunes(context.Background(), deps, ip, puerto, "", "http", cfgDePrueba())

	for _, s := range signals {
		if strings.HasPrefix(s.Title, "Ruta expuesta:") {
			t.Errorf("no debería reportar rutas expuestas contra un servidor que responde 200 para todo, signals=%+v", signals)
		}
	}
	if !tieneTituloConPrefijo(signals, "El servidor responde 200 para rutas inexistentes") {
		t.Errorf("esperaba la señal de aviso de comodín, signals=%+v", signals)
	}
}

func TestCheckRutasComunes_RutaRealDistintaDelComodin_SigueDetectandose(t *testing.T) {
	// El servidor responde 200 comodín para rutas desconocidas, PERO /.env
	// realmente existe y devuelve un contenido bien distinto (mucho más
	// corto) — debe seguir reportándose, la detección de comodín no debe
	// tapar un hallazgo real.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.env" {
			w.Write([]byte("DB_PASSWORD=secreto"))
			return
		}
		w.Write([]byte(strings.Repeat("Unauthorized Activity Detected. ", 20)))
	}))
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	deps := checks.ExposureDeps{Limiter: limiterDePruebaChecks()}
	signals := checks.CheckRutasComunes(context.Background(), deps, ip, puerto, "", "http", cfgDePrueba())

	if !tieneTitulo(signals, "Ruta expuesta: /.env") {
		t.Errorf("esperaba que /.env se siga reportando (contenido distinto del comodín), signals=%+v", signals)
	}
	if tieneTitulo(signals, "Ruta expuesta: /.git/config") {
		t.Errorf("no debería reportar /.git/config (mismo tamaño que el comodín), signals=%+v", signals)
	}
}

func tieneTituloConPrefijo(signals []domain.Signal, prefijo string) bool {
	for _, s := range signals {
		if strings.HasPrefix(s.Title, prefijo) {
			return true
		}
	}
	return false
}

func TestCheckRutasComunes_SinNadaExpuesto_NoGeneraSenales(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	deps := checks.ExposureDeps{Limiter: limiterDePruebaChecks()}
	signals := checks.CheckRutasComunes(context.Background(), deps, ip, puerto, "", "http", cfgDePrueba())

	if len(signals) != 0 {
		t.Errorf("esperaba 0 señales, obtuve %+v", signals)
	}
}

func TestCheckRutasComunes_SecurityTxtPresente_GeneraSenalInformativa(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/security.txt" {
			w.Write([]byte("Contact: security@ejemplo.com"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	deps := checks.ExposureDeps{Limiter: limiterDePruebaChecks()}
	signals := checks.CheckRutasComunes(context.Background(), deps, ip, puerto, "", "http", cfgDePrueba())

	encontrada := false
	for _, s := range signals {
		if s.Title == "security.txt publicado" {
			encontrada = true
			if s.Severity != domain.SeverityInfo {
				t.Errorf("severity = %s, esperaba info", s.Severity)
			}
		}
	}
	if !encontrada {
		t.Errorf("esperaba señal de security.txt, signals=%+v", signals)
	}
}

func TestCheckRutasComunes_RobotsYSitemapPresentes_GeneranSenalPasiva(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			w.Write([]byte("User-agent: *\nDisallow: /admin"))
		case "/sitemap.xml":
			w.Write([]byte("<urlset></urlset>"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	deps := checks.ExposureDeps{Limiter: limiterDePruebaChecks()}
	signals := checks.CheckRutasComunes(context.Background(), deps, ip, puerto, "", "http", cfgDePrueba())

	var vistoRobots, vistoSitemap bool
	for _, s := range signals {
		switch s.Title {
		case "robots.txt publicado":
			vistoRobots = true
			if s.Severity != domain.SeverityInfo || !s.Passive {
				t.Errorf("robots.txt: signal mal formada (esperaba info + passive), %+v", s)
			}
		case "sitemap.xml publicado":
			vistoSitemap = true
			if s.Severity != domain.SeverityInfo || !s.Passive {
				t.Errorf("sitemap.xml: signal mal formada (esperaba info + passive), %+v", s)
			}
		}
	}
	if !vistoRobots || !vistoSitemap {
		t.Errorf("esperaba señales de robots.txt y sitemap.xml, signals=%+v", signals)
	}
}

func TestCheckRutasComunes_RobotsConDisallowSensible_GeneraSenalDeContenido(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/robots.txt" {
			w.Write([]byte("User-agent: *\nDisallow: /wp-admin/\nDisallow: /backup-old/\nDisallow: /publico/\n"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	deps := checks.ExposureDeps{Limiter: limiterDePruebaChecks()}
	signals := checks.CheckRutasComunes(context.Background(), deps, ip, puerto, "", "http", cfgDePrueba())

	encontrada := false
	for _, s := range signals {
		if strings.Contains(s.Title, "robots.txt lista") {
			encontrada = true
			if s.Severity != domain.SeverityLow || !s.Passive || s.Category != domain.SignalCategoryExposedPaths {
				t.Errorf("signal mal formada: %+v", s)
			}
			if !strings.Contains(string(s.Detail), "wp-admin") || !strings.Contains(string(s.Detail), "backup-old") {
				t.Errorf("detail = %s, esperaba que incluyera las rutas sensibles", s.Detail)
			}
			if strings.Contains(string(s.Detail), "/publico/") {
				t.Errorf("detail = %s, no debería incluir una ruta sin fragmento sensible", s.Detail)
			}
		}
	}
	if !encontrada {
		t.Errorf("esperaba señal de robots.txt con rutas sensibles, signals=%+v", signals)
	}
}

func TestCheckRutasComunes_RobotsSinDisallowSensible_NoGeneraSenalDeContenido(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/robots.txt" {
			w.Write([]byte("User-agent: *\nDisallow: /publico/\nDisallow: /blog/borradores/\n"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	deps := checks.ExposureDeps{Limiter: limiterDePruebaChecks()}
	signals := checks.CheckRutasComunes(context.Background(), deps, ip, puerto, "", "http", cfgDePrueba())

	for _, s := range signals {
		if strings.Contains(s.Title, "robots.txt lista") {
			t.Errorf("no debería reportar rutas sin fragmentos sensibles, signals=%+v", signals)
		}
	}
}

func TestCheckListadoDirectorio_IndexOfEnElBody_GeneraSenalAlta(t *testing.T) {
	body := []byte(`<html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1></body></html>`)

	signals := checks.CheckListadoDirectorio(body, "http://ejemplo.com/uploads/")

	if len(signals) != 1 {
		t.Fatalf("signals = %+v, se esperaba 1", signals)
	}
	s := signals[0]
	if s.Severity != domain.SeverityHigh || s.Category != domain.SignalCategoryExposedPaths || s.Passive {
		t.Errorf("signal mal formada: %+v", s)
	}
	if !strings.Contains(s.Title, "http://ejemplo.com/uploads/") {
		t.Errorf("Title = %q, esperaba que incluyera la ruta", s.Title)
	}
}

func TestCheckListadoDirectorio_PaginaNormal_NoGeneraSenal(t *testing.T) {
	body := []byte(`<html><head><title>Bienvenido</title></head><body>Hola</body></html>`)

	if signals := checks.CheckListadoDirectorio(body, "http://ejemplo.com/"); len(signals) != 0 {
		t.Errorf("esperaba 0 señales, obtuve %+v", signals)
	}
}

func TestCheckRutasComunes_UsaDialPinned(t *testing.T) {
	var hostRecibido string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hostRecibido = r.Host
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	deps := checks.ExposureDeps{Limiter: limiterDePruebaChecks()}
	checks.CheckRutasComunes(context.Background(), deps, ip, puerto, "custom.ejemplo.com", "http", cfgDePrueba())

	if !strings.HasPrefix(hostRecibido, "custom.ejemplo.com") {
		t.Errorf("Host recibido = %q, esperaba que empezara con custom.ejemplo.com (dial pinned)", hostRecibido)
	}
}

func TestCheckBuckets_DigitalOceanSpacesYListadoBlobs(t *testing.T) {
	// XML de listado de S3/DO Spaces mockeado
	xmlS3 := `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
    <Name>ejemplo-backup</Name>
    <Contents>
        <Key>bupa/certificados_automaticos/1.pdf</Key>
        <LastModified>2022-01-27T15:23:01.000Z</LastModified>
        <Size>109568</Size>
    </Contents>
</ListBucketResult>`

	// XML de listado de Azure mockeado
	xmlAzure := `<?xml version="1.0" encoding="utf-8"?>
<EnumerationResults>
  <Blobs>
    <Blob>
      <Name>Bupa CL.pdf</Name>
      <Properties>
        <Last-Modified>Thu, 27 Jan 2022 15:23:01 GMT</Last-Modified>
        <Content-Length>35840</Content-Length>
      </Properties>
    </Blob>
  </Blobs>
</EnumerationResults>`

	srvS3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		w.Write([]byte(xmlS3))
	}))
	defer srvS3.Close()

	srvAzure := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		w.Write([]byte(xmlAzure))
	}))
	defer srvAzure.Close()

	privado := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer privado.Close()

	// json para deserializar en el assert de test
	type blobInfo struct {
		Path         string `json:"path"`
		LastModified string `json:"last_modified"`
		SizeHuman    string `json:"size_human"`
	}
	type bucketDetail struct {
		Proveedor  string     `json:"proveedor"`
		Bucket     string     `json:"bucket"`
		URL        string     `json:"url"`
		BucketHost string     `json:"bucket_host"`
		Blobs      []blobInfo `json:"blobs,omitempty"`
	}

	deps := checks.ExposureDeps{
		HTTPClient: srvS3.Client(), Limiter: limiterDePruebaChecks(),
		S3BaseURLFmt: srvS3.URL + "?bucket=%s",
		AzureBaseURLFmt: srvAzure.URL + "?bucket=%s",
		GCSBaseURLFmt: privado.URL + "?bucket=%s",
		DOBaseURLFmt: srvS3.URL + "?bucket=%s&region=%s",
	}

	signals := checks.CheckBuckets(context.Background(), deps, "ejemplo")

	var vistoDO, vistoAzure bool
	for _, s := range signals {
		// En DO Spaces el proveedor es 'dos'
		if strings.Contains(s.Title, "DigitalOcean") {
			vistoDO = true
			if s.Severity != domain.SeverityHigh {
				t.Errorf("severity DO = %s, esperaba high", s.Severity)
			}
			var det bucketDetail
			if err := json.Unmarshal(s.Detail, &det); err != nil {
				t.Fatalf("error deserializando detail DO: %v", err)
			}
			if det.Proveedor != "dos" || len(det.Blobs) != 1 {
				t.Errorf("detail DO incorrecto: %+v", det)
			}
			b := det.Blobs[0]
			if b.Path != "bupa/certificados_automaticos/1.pdf" || b.LastModified != "2022-01-27" || b.SizeHuman != "107 KB" {
				t.Errorf("blob DO incorrecto: %+v", b)
			}
		} else if strings.Contains(s.Title, "Azure") {
			vistoAzure = true
			if s.Severity != domain.SeverityHigh {
				t.Errorf("severity Azure = %s, esperaba high", s.Severity)
			}
			var det bucketDetail
			if err := json.Unmarshal(s.Detail, &det); err != nil {
				t.Fatalf("error deserializando detail Azure: %v", err)
			}
			if det.Proveedor != "azure" || len(det.Blobs) != 1 {
				t.Errorf("detail Azure incorrecto: %+v", det)
			}
			b := det.Blobs[0]
			if b.Path != "Bupa CL.pdf" || b.LastModified != "2022-01-27" || b.SizeHuman != "35 KB" {
				t.Errorf("blob Azure incorrecto: %+v", b)
			}
		}
	}

	if !vistoDO {
		t.Errorf("esperaba señal de DigitalOcean Spaces publico")
	}
	if !vistoAzure {
		t.Errorf("esperaba señal de Azure publico")
	}
}

func TestCheckRutasComunes_WAFDevuelveHTMLConStatus200_SeDescartaComoFalsoPositivo(t *testing.T) {
	// El servidor responde 200 OK con una página HTML de bloqueo WAF/403 para cualquier ruta sensible
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/tjscan-canario-de-ruta-inexistente-4f8c9a2e" {
			// El canario responde 404 porque no es una ruta sensible interceptada por el WAF
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<!DOCTYPE html><html><head><title>403 Forbidden</title></head><body><h1>403 Forbidden</h1>Transaction ID: 12345</body></html>`))
	}))
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	deps := checks.ExposureDeps{Limiter: limiterDePruebaChecks()}
	signals := checks.CheckRutasComunes(context.Background(), deps, ip, puerto, "", "http", cfgDePrueba())

	// No debe reportar ninguna ruta expuesta ya que todas devolvieron HTML de bloqueo
	for _, s := range signals {
		if strings.HasPrefix(s.Title, "Ruta expuesta:") {
			t.Errorf("no debería reportar rutas expuestas si la respuesta es HTML de bloqueo WAF, signals=%+v", signals)
		}
	}
}

func TestCheckRutasComunes_EnvInvalidoEnTextoPlano_SeDescartaComoFalsoPositivo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/tjscan-canario-de-ruta-inexistente-4f8c9a2e" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		// Servidor responde 200 OK con texto plano de bloqueo WAF
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte("Access Denied. Your transaction ID is 12345. Blocked by ModSecurity."))
	}))
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	deps := checks.ExposureDeps{Limiter: limiterDePruebaChecks()}
	signals := checks.CheckRutasComunes(context.Background(), deps, ip, puerto, "", "http", cfgDePrueba())

	for _, s := range signals {
		if strings.HasPrefix(s.Title, "Ruta expuesta:") {
			t.Errorf("no debería reportar rutas expuestas si es una página de bloqueo de WAF en texto plano, signals=%+v", signals)
		}
	}
}

func TestCheckRutasComunes_DumpsSQLYBackupsValidos(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/tjscan-canario-de-ruta-inexistente-4f8c9a2e" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		// Simular archivos reales según el path pedido
		switch r.URL.Path {
		case "/backup.sql":
			w.Write([]byte("-- MySQL dump 10.13\nCREATE TABLE usuarios (id INT);\n"))
		case "/wp-config.php.bak":
			w.Write([]byte("<?php\ndefine('DB_PASSWORD', 'supersecreto');\ndefine('DB_USER', 'root');\n"))
		case "/backup.zip":
			w.Write([]byte{0x50, 0x4B, 0x03, 0x04, 0x0A, 0x00, 0x00, 0x00}) // Cabecera ZIP real
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	deps := checks.ExposureDeps{Limiter: limiterDePruebaChecks()}
	signals := checks.CheckRutasComunes(context.Background(), deps, ip, puerto, "", "http", cfgDePrueba())

	encontradas := make(map[string]bool)
	for _, s := range signals {
		if strings.Contains(s.Title, "/backup.sql") {
			encontradas["sql"] = true
		} else if strings.Contains(s.Title, "/wp-config.php.bak") {
			encontradas["wp-config"] = true
		} else if strings.Contains(s.Title, "/backup.zip") {
			encontradas["zip"] = true
		}
	}

	if !encontradas["sql"] {
		t.Errorf("debió detectar backup.sql expuesto")
	}
	if !encontradas["wp-config"] {
		t.Errorf("debió detectar wp-config.php.bak expuesto")
	}
	if !encontradas["zip"] {
		t.Errorf("debió detectar backup.zip expuesto")
	}
}

func TestCheckRutasComunes_EstructurasGitYGestoresBaseDatos(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/tjscan-canario-de-ruta-inexistente-4f8c9a2e" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.URL.Path {
		case "/.git/HEAD":
			w.Write([]byte("ref: refs/heads/main\n"))
		case "/.git/index":
			w.Write([]byte{0x44, 0x49, 0x52, 0x43, 0x00, 0x00, 0x00, 0x02}) // DIRC
		case "/phpmyadmin/":
			w.Write([]byte("<html><title>phpMyAdmin</title><body>Welcome to phpMyAdmin PMA_</body></html>"))
		case "/phpinfo.php":
			w.Write([]byte("<html><body>phpinfo() PHP Version 8.2.3</body></html>"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	deps := checks.ExposureDeps{Limiter: limiterDePruebaChecks()}
	signals := checks.CheckRutasComunes(context.Background(), deps, ip, puerto, "", "http", cfgDePrueba())

	encontradas := make(map[string]bool)
	for _, s := range signals {
		if strings.Contains(s.Title, "/.git/HEAD") {
			encontradas["git-head"] = true
		} else if strings.Contains(s.Title, "/.git/index") {
			encontradas["git-index"] = true
		} else if strings.Contains(s.Title, "/phpmyadmin/") {
			encontradas["phpmyadmin"] = true
		} else if strings.Contains(s.Title, "/phpinfo.php") {
			encontradas["phpinfo"] = true
		}
	}

	if !encontradas["git-head"] {
		t.Errorf("debió detectar .git/HEAD expuesto")
	}
	if !encontradas["git-index"] {
		t.Errorf("debió detectar .git/index expuesto")
	}
	if !encontradas["phpmyadmin"] {
		t.Errorf("debió detectar phpmyadmin expuesto")
	}
	if !encontradas["phpinfo"] {
		t.Errorf("debió detectar phpinfo expuesto")
	}
}
