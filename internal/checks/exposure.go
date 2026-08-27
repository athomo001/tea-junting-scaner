package checks

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"tjscan/internal/domain"
	"tjscan/internal/ratelimit"
	"tjscan/internal/scanner"
)

// sufijosBucket son los patrones de nombre de bucket a probar a partir del
// nombre de dominio/organización — spec/07-superficie-de-amenaza.md
// sección D.
var sufijosBucket = []string{"", "-backup", "-dev", "-static", "-assets", "-media"}

var reNoAlfanumerico = regexp.MustCompile(`[^a-z0-9-]+`)

// regionesDO es la lista de regiones más comunes para probar en DigitalOcean Spaces.
var regionesDO = []string{"nyc3", "ams3", "sfo3", "sgp1", "fra1", "syd1"}

// BlobInfo almacena los detalles de un archivo individual expuesto en el bucket.
type BlobInfo struct {
	Path         string `json:"path"`
	LastModified string `json:"last_modified"`
	SizeHuman    string `json:"size_human"`
}

// BucketDetail representa los detalles completos estructurados de un bucket expuesto.
type BucketDetail struct {
	Proveedor  string     `json:"proveedor"`
	Bucket     string     `json:"bucket"`
	URL        string     `json:"url"`
	BucketHost string     `json:"bucket_host"`
	Blobs      []BlobInfo `json:"blobs,omitempty"`
}

// GenerarCandidatosBucket sanitiza nombre (minúsculas, solo alfanumérico y
// guiones — restricción real de nombres de bucket en los 3 proveedores) y
// arma los candidatos de la sección D, incluyendo "www-{nombre}".
func GenerarCandidatosBucket(nombre string) []string {
	base := sanitizarNombreBucket(nombre)
	if base == "" {
		return nil
	}
	candidatos := make([]string, 0, len(sufijosBucket)+1)
	for _, s := range sufijosBucket {
		candidatos = append(candidatos, base+s)
	}
	candidatos = append(candidatos, "www-"+base)
	return candidatos
}

func sanitizarNombreBucket(nombre string) string {
	s := strings.ToLower(strings.TrimSpace(nombre))
	s = reNoAlfanumerico.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	return s
}

// indicadorListadoPublico son las cadenas que indican que la respuesta es un
// listado XML público del bucket (no un error de acceso) — el formato de
// listado de GCS también usa el elemento raíz "ListBucketResult" (API
// compatible con S3), Azure usa "EnumerationResults".
var indicadorListadoPublico = map[string]string{
	"s3":    "ListBucketResult",
	"azure": "EnumerationResults",
	"gcs":   "ListBucketResult",
	"dos":   "ListBucketResult",
}

// ExposureDeps agrupa las dependencias de CheckExposure — hace su propio
// I/O (spec/07-superficie-de-amenaza.md secciones D/E), mismo criterio que
// el resto de checks/ con I/O propio (ver nota en spec/02-arquitectura.md).
type ExposureDeps struct {
	HTTPClient *http.Client // para los buckets: infraestructura de terceros (AWS/Azure/GCS/DO), no dial-pinned al objetivo
	Limiter    *ratelimit.Limiter
	Timeout    time.Duration

	S3BaseURLFmt    string // default "https://%s.s3.amazonaws.com"
	AzureBaseURLFmt string // default "https://%s.blob.core.windows.net/?restype=container&comp=list"
	GCSBaseURLFmt   string // default "https://storage.googleapis.com/%s"
	DOBaseURLFmt    string // default "https://%s.%s.digitaloceanspaces.com"
}

func (d ExposureDeps) s3URL(bucket string) string {
	f := d.S3BaseURLFmt
	if f == "" {
		f = "https://%s.s3.amazonaws.com"
	}
	return fmt.Sprintf(f, bucket)
}

func (d ExposureDeps) azureURL(bucket string) string {
	f := d.AzureBaseURLFmt
	if f == "" {
		f = "https://%s.blob.core.windows.net/?restype=container&comp=list"
	}
	url := fmt.Sprintf(f, bucket)
	// Si la URL se sobrescribe pero no tiene el query para listar el container raíz, se añade.
	if !strings.Contains(url, "comp=list") && strings.Contains(url, ".blob.core.windows.net") {
		if strings.Contains(url, "?") {
			url += "&restype=container&comp=list"
		} else {
			url += "/?restype=container&comp=list"
		}
	}
	return url
}

func (d ExposureDeps) gcsURL(bucket string) string {
	f := d.GCSBaseURLFmt
	if f == "" {
		f = "https://storage.googleapis.com/%s"
	}
	return fmt.Sprintf(f, bucket)
}

func (d ExposureDeps) dosURL(bucket, region string) string {
	f := d.DOBaseURLFmt
	if f == "" {
		f = "https://%s.%s.digitaloceanspaces.com"
	}
	if strings.Count(f, "%s") == 1 {
		return fmt.Sprintf(f, bucket)
	}
	return fmt.Sprintf(f, bucket, region)
}

// CheckBuckets prueba cada candidato de GenerarCandidatosBucket contra los 4
// proveedores — AWS S3, Azure, GCS, y DigitalOcean Spaces.
func CheckBuckets(ctx context.Context, deps ExposureDeps, nombreOrg string) []domain.Signal {
	var signals []domain.Signal
	for _, bucket := range GenerarCandidatosBucket(nombreOrg) {
		// Proveedores estándar
		for proveedor, url := range map[string]string{
			"s3": deps.s3URL(bucket), "azure": deps.azureURL(bucket), "gcs": deps.gcsURL(bucket),
		} {
			if raw, esPublico := esListadoPublico(ctx, deps, url, proveedor); esPublico {
				host := obtenerBucketHost(url)
				blobs := parsearBlobs(raw, proveedor, host)
				
				detail, _ := json.Marshal(BucketDetail{
					Proveedor:  proveedor,
					Bucket:     bucket,
					URL:        url,
					BucketHost: host,
					Blobs:      blobs,
				})

				signals = append(signals, domain.Signal{
					Category: domain.SignalCategoryStorage, Severity: domain.SeverityHigh,
					Title:  fmt.Sprintf("Bucket %s público: %s", nombreProveedor(proveedor), bucket),
					Detail: detail, Passive: false,
				})
			}
		}

		// DigitalOcean Spaces (comprueba las regiones comunes)
		for _, region := range regionesDO {
			url := deps.dosURL(bucket, region)
			if raw, esPublico := esListadoPublico(ctx, deps, url, "dos"); esPublico {
				host := obtenerBucketHost(url)
				blobs := parsearBlobs(raw, "dos", host)

				detail, _ := json.Marshal(BucketDetail{
					Proveedor:  "dos",
					Bucket:     bucket,
					URL:        url,
					BucketHost: host,
					Blobs:      blobs,
				})

				signals = append(signals, domain.Signal{
					Category: domain.SignalCategoryStorage, Severity: domain.SeverityHigh,
					Title:  fmt.Sprintf("Bucket %s público: %s", nombreProveedor("dos"), bucket),
					Detail: detail, Passive: false,
				})
			}
		}
	}
	return signals
}

func nombreProveedor(p string) string {
	switch p {
	case "s3":
		return "S3"
	case "azure":
		return "Azure"
	case "gcs":
		return "GCS"
	case "dos":
		return "DigitalOcean"
	}
	return p
}

func esListadoPublico(ctx context.Context, deps ExposureDeps, url, proveedor string) ([]byte, bool) {
	raw, status, err := getConLimiter(ctx, deps.HTTPClient, deps.Limiter, deps.Timeout, "exposure_"+proveedor, url)
	if err != nil || status != http.StatusOK {
		return nil, false
	}
	if strings.Contains(string(raw), indicadorListadoPublico[proveedor]) {
		return raw, true
	}
	return nil, false
}

// rutasComunes son las rutas de mala configuración de la sección E —
// best-effort, no exhaustivo (mismo criterio que los selectores DKIM de
// 07-A). security.txt es informativo, se maneja aparte.
var rutasComunes = []string{
	"/.git/config", "/.git/HEAD", "/.git/index", "/.env", "/.env.bak", "/.env.old", "/.env.local",
	"/.env.example", "/.env.dist", "/.DS_Store", "/backup.zip", "/backup.tar.gz", "/backup.rar",
	"/backup.7z", "/site.bak", "/phpinfo.php", "/info.php", "/.secrets", "/secrets.json",
	"/wp-config.php.bak", "/wp-config.php.old", "/wp-config.php.txt", "/wp-config.php~",
	"/config.php.txt", "/config.php.bak", "/config.php.old",
	"/database.php.bak", "/database.php.old", "/database.php.txt",
	"/backup.sql", "/database.sql", "/db.sql", "/dump.sql", "/mysql.sql", "/data.sql",
	"/phpmyadmin/", "/adminer.php",
}

const rutaSecurityTxt = "/.well-known/security.txt"

// rutasPasivas son robots.txt/sitemap.xml (spec/07-superficie-de-amenaza.md
// sección E, título: "y robots.txt/sitemap.xml como pasada pasiva") — se
// piden en la misma pasada dial-pinned que rutasComunes, pero a diferencia
// de esas, Passive=true en la Signal resultante: son archivos que el propio
// sitio publica a propósito para buscadores, "no revelan nada que el sitio
// no quiera que se lea".
var rutasPasivas = []string{"/robots.txt", "/sitemap.xml"}

// rutaCanario es una ruta que casi seguro no existe en ningún servidor real
// — se pide primero para tener una línea base de "cómo responde este
// servidor a algo que no existe". Sin esto, un servidor que devuelve 200
// para *cualquier* ruta (un WAF/CDN con una página de bloqueo genérica que
// atrapa todo, o un framework con "soft 404") hace que este chequeo reporte
// como "expuestos" archivos que en realidad nunca existieron: respondió lo
// mismo para /.git/config, /.env, etc. porque responde lo mismo para
// *cualquier* ruta, no porque esos archivos existan — caso real detectado:
// un objetivo devolvía 200 con una página "Unauthorized Activity Detected"
// (bloqueo de bot) para toda ruta desconocida, reportado antes como 4
// hallazgos "expuestos" distintos.
const rutaCanario = "/tjscan-canario-de-ruta-inexistente-4f8c9a2e"

// lineaBase es la respuesta de rutaCanario — alcanza con status + tamaño de
// body para detectar un "todo devuelve 200", sin comparar contenido byte a
// byte: una página de bloqueo real suele incrustar un valor que cambia por
// request (ej. un "Case Number" o un timestamp) que rompería una
// comparación exacta.
type lineaBase struct {
	status    int
	tamano    int
	confiable bool // false si no se pudo obtener el canario (error de red): no se filtra nada en ese caso, mismo criterio best-effort del resto de checks/
}

func obtenerLineaBase(ctx context.Context, deps ExposureDeps, client *http.Client, base string) lineaBase {
	raw, status, err := getConLimiter(ctx, client, deps.Limiter, deps.Timeout, "exposure_ruta", base+rutaCanario)
	if err != nil {
		return lineaBase{}
	}
	return lineaBase{status: status, tamano: len(raw), confiable: true}
}

// pareceComodin compara una respuesta candidata contra la línea base del
// canario. tolerancia = 10% del tamaño del canario (mínimo 32 bytes) para
// no exigir un match exacto de bytes, ver rutaCanario.
func (b lineaBase) pareceComodin(status, tamano int) bool {
	if !b.confiable || b.status != status {
		return false
	}
	tolerancia := b.tamano / 10
	if tolerancia < 32 {
		tolerancia = 32
	}
	diff := b.tamano - tamano
	if diff < 0 {
		diff = -diff
	}
	return diff <= tolerancia
}

// CheckRutasComunes prueba rutasComunes + security.txt contra el mismo
// host:puerto que httpprobe ya confirmó — dial pinned (scanner.ClientePinned),
// nunca vuelve a resolver el hostname (spec/05-reglas-de-negocio.md).
func CheckRutasComunes(ctx context.Context, deps ExposureDeps, ip string, puerto int, hostname, protocolo string, probeCfg scanner.HTTPProbeConfig) []domain.Signal {
	client, _, base := scanner.ClientePinned(ip, puerto, hostname, protocolo, probeCfg)
	base = strings.TrimSuffix(base, "/")
	linea := obtenerLineaBase(ctx, deps, client, base)

	var signals []domain.Signal
	comodinesDescartados := 0

	for _, ruta := range rutasComunes {
		raw, status, err := getConLimiter(ctx, client, deps.Limiter, deps.Timeout, "exposure_ruta", base+ruta)
		if err != nil || status != http.StatusOK {
			continue
		}
		if linea.pareceComodin(status, len(raw)) {
			comodinesDescartados++
			continue
		}
		// Validar que el contenido de la respuesta coincida con la firma del archivo esperado
		if !esContenidoValido(ruta, raw) {
			continue
		}
		detail, _ := json.Marshal(map[string]string{"ruta": ruta})
		signals = append(signals, domain.Signal{
			Category: domain.SignalCategoryExposedPaths, Severity: domain.SeverityHigh,
			Title: fmt.Sprintf("Ruta expuesta: %s", ruta), Detail: detail, Passive: false,
		})
	}

	if raw, status, err := getConLimiter(ctx, client, deps.Limiter, deps.Timeout, "exposure_ruta", base+rutaSecurityTxt); err == nil && status == http.StatusOK {
		if linea.pareceComodin(status, len(raw)) {
			comodinesDescartados++
		} else if esContenidoValido(rutaSecurityTxt, raw) {
			signals = append(signals, domain.Signal{
				Category: domain.SignalCategoryExposedPaths, Severity: domain.SeverityInfo,
				Title: "security.txt publicado", Detail: []byte(`{}`), Passive: false,
			})
		}
	}

	for _, ruta := range rutasPasivas {
		raw, status, err := getConLimiter(ctx, client, deps.Limiter, deps.Timeout, "exposure_ruta", base+ruta)
		if err != nil || status != http.StatusOK {
			continue
		}
		if linea.pareceComodin(status, len(raw)) {
			comodinesDescartados++
			continue
		}
		if !esContenidoValido(ruta, raw) {
			continue
		}
		detail, _ := json.Marshal(map[string]string{"ruta": ruta})
		signals = append(signals, domain.Signal{
			Category: domain.SignalCategoryExposedPaths, Severity: domain.SeverityInfo,
			Title: fmt.Sprintf("%s publicado", strings.TrimPrefix(ruta, "/")), Detail: detail, Passive: true,
		})
		if ruta == "/robots.txt" {
			signals = append(signals, analizarRobotsTxt(raw)...)
		}
	}

	if comodinesDescartados > 0 {
		detail, _ := json.Marshal(map[string]int{"candidatos_descartados": comodinesDescartados})
		signals = append(signals, domain.Signal{
			Category: domain.SignalCategoryExposedPaths, Severity: domain.SeverityInfo,
			Title:  fmt.Sprintf("El servidor responde 200 para rutas inexistentes (posible WAF/bloqueo) — %d candidato(s) descartado(s) por no ser confiables", comodinesDescartados),
			Detail: detail, Passive: false,
		})
	}

	return signals
}

// rutasSensiblesEnRobots son fragmentos de path que, si aparecen en una
// línea Disallow de robots.txt, valen la pena señalar aparte — un dueño de
// sitio suele usar Disallow justamente para pedirle a los buscadores que no
// indexen sus rutas más sensibles, lo que las convierte en la lista de
// candidatos más directa para revisar a mano (mismo criterio que un ítem
// estándar de un checklist manual de pentesting: "leer el robots.txt buscando
// rutas interesantes"). Passive: robots.txt es información que el propio
// sitio publicó a propósito.
var rutasSensiblesEnRobots = []string{
	"admin", "backup", "config", "database", "db", ".git", ".env",
	"private", "secret", "staging", "test", "internal", "phpmyadmin", "wp-admin",
}

var reDisallow = regexp.MustCompile(`(?im)^\s*Disallow:\s*(\S+)`)

// analizarRobotsTxt busca, entre las rutas que robots.txt le pide a los
// buscadores que NO indexen, cuáles contienen algún fragmento de
// rutasSensiblesEnRobots — no valida si esas rutas existen de verdad ni las
// visita (seguiría siendo un GET adicional no pedido), solo señala cuáles
// vale la pena mirar a mano.
func analizarRobotsTxt(raw []byte) []domain.Signal {
	var encontradas []string
	vistas := make(map[string]bool)
	for _, m := range reDisallow.FindAllStringSubmatch(string(raw), -1) {
		ruta := m[1]
		rutaLower := strings.ToLower(ruta)
		for _, fragmento := range rutasSensiblesEnRobots {
			if strings.Contains(rutaLower, fragmento) && !vistas[ruta] {
				vistas[ruta] = true
				encontradas = append(encontradas, ruta)
				break
			}
		}
	}
	if len(encontradas) == 0 {
		return nil
	}
	detail, _ := json.Marshal(map[string]any{"rutas": encontradas})
	return []domain.Signal{{
		Category: domain.SignalCategoryExposedPaths, Severity: domain.SeverityLow,
		Title:  fmt.Sprintf("robots.txt lista %d ruta(s) potencialmente sensible(s) en Disallow", len(encontradas)),
		Detail: detail, Passive: true,
	}}
}

// indicadoresListadoDirectorio son las cadenas típicas del listado
// autogenerado de un servidor web (Apache/nginx "autoindex") cuando una
// carpeta sin index se sirve directo — ítem estándar de un checklist manual
// de pentesting ("directory listing / Index of").
var indicadoresListadoDirectorio = []string{"Index of /", "<title>Index of", "Directory listing for"}

// CheckListadoDirectorio es una función pura sobre el body ya descargado por
// httpprobe/CheckRutasComunes — sin I/O propio, mismo criterio que
// CheckWebHeaders/CheckTechFingerprint ("activo pero sin requests
// adicionales"). Se aplica sobre cada ruta ya visitada (la raíz vía
// httpprobe, y cada una de rutasComunes/rutasPasivas), no dispara ningún GET
// nuevo.
func CheckListadoDirectorio(body []byte, ruta string) []domain.Signal {
	texto := string(body)
	for _, indicador := range indicadoresListadoDirectorio {
		if strings.Contains(texto, indicador) {
			detail, _ := json.Marshal(map[string]string{"ruta": ruta})
			return []domain.Signal{{
				Category: domain.SignalCategoryExposedPaths, Severity: domain.SeverityHigh,
				Title: fmt.Sprintf("Listado de directorio expuesto: %s", ruta), Detail: detail, Passive: false,
			}}
		}
	}
	return nil
}

func getConLimiter(ctx context.Context, client *http.Client, limiter *ratelimit.Limiter, timeout time.Duration, limiterKey, url string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	if timeout > 0 {
		ctxTimeout, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		req = req.WithContext(ctxTimeout)
	}

	if limiter != nil {
		if err := limiter.Wait(ctx, limiterKey); err != nil {
			return nil, 0, err
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		if limiter != nil {
			limiter.RecordFailure(limiterKey)
		}
		return nil, 0, err
	}
	defer resp.Body.Close()
	if limiter != nil {
		limiter.RecordSuccess(limiterKey)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	return raw, resp.StatusCode, err
}

const maxBodyBytes = 512 * 1024

// s3Contents define la estructura de cada objeto dentro de ListBucketResult.
type s3Contents struct {
	Key          string `xml:"Key"`
	LastModified string `xml:"LastModified"`
	Size         int64  `xml:"Size"`
}

// s3ListBucketResult es la estructura raíz para la API compatible con S3 (AWS, GCS y DO Spaces).
type s3ListBucketResult struct {
	XMLName  xml.Name     `xml:"ListBucketResult"`
	Contents []s3Contents `xml:"Contents"`
}

// azureBlob representa un objeto blob individual en Azure Storage.
type azureBlob struct {
	Name       string `xml:"Name"`
	Properties struct {
		LastModified  string `xml:"Last-Modified"`
		ContentLength int64  `xml:"Content-Length"`
	} `xml:"Properties"`
}

// azureEnumerationResults es la estructura raíz de listado para Azure Blob Storage.
type azureEnumerationResults struct {
	XMLName xml.Name    `xml:"EnumerationResults"`
	Blobs   []azureBlob `xml:"Blobs>Blob"`
}

// parsearBlobs procesa el XML devuelto por un bucket público y extrae la lista de archivos (hasta un máximo de 500).
func parsearBlobs(raw []byte, proveedor, bucketHost string) []BlobInfo {
	var list []BlobInfo
	const maxBlobs = 500

	switch proveedor {
	case "s3", "gcs", "dos":
		var res s3ListBucketResult
		if err := xml.Unmarshal(raw, &res); err != nil {
			return nil
		}
		for i, item := range res.Contents {
			if i >= maxBlobs {
				break
			}
			fecha := ""
			// Intentar parsear las variantes comunes de fecha/hora de S3/GCS
			if t, err := time.Parse(time.RFC3339, item.LastModified); err == nil {
				fecha = t.Format("2006-01-02")
			} else if t, err := time.Parse("2006-01-02T15:04:05.000Z", item.LastModified); err == nil {
				fecha = t.Format("2006-01-02")
			} else if len(item.LastModified) >= 10 {
				fecha = item.LastModified[:10]
			} else {
				fecha = item.LastModified
			}

			list = append(list, BlobInfo{
				Path:         item.Key,
				LastModified: fecha,
				SizeHuman:    bytesToHuman(item.Size),
			})
		}

	case "azure":
		var res azureEnumerationResults
		if err := xml.Unmarshal(raw, &res); err != nil {
			return nil
		}
		for i, item := range res.Blobs {
			if i >= maxBlobs {
				break
			}
			fecha := ""
			// Azure utiliza formatos basados en RFC1123 en su API XML
			if t, err := time.Parse(time.RFC1123, item.Properties.LastModified); err == nil {
				fecha = t.Format("2006-01-02")
			} else if t, err := time.Parse(time.RFC1123Z, item.Properties.LastModified); err == nil {
				fecha = t.Format("2006-01-02")
			} else if t, err := time.Parse(time.RFC3339, item.Properties.LastModified); err == nil {
				fecha = t.Format("2006-01-02")
			} else if len(item.Properties.LastModified) >= 10 {
				fecha = item.Properties.LastModified[:10]
			} else {
				fecha = item.Properties.LastModified
			}

			list = append(list, BlobInfo{
				Path:         item.Name,
				LastModified: fecha,
				SizeHuman:    bytesToHuman(item.Properties.ContentLength),
			})
		}
	}
	return list
}

// bytesToHuman formatea un tamaño en bytes a una representación legible por humanos.
func bytesToHuman(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	suffix := []string{"KB", "MB", "GB", "TB"}[exp]
	return fmt.Sprintf("%.0f %s", float64(b)/float64(div), suffix)
}

// obtenerBucketHost extrae la porción del Host de una URL de bucket de almacenamiento.
func obtenerBucketHost(urlStr string) string {
	host := urlStr
	host = strings.TrimPrefix(host, "https://")
	host = strings.TrimPrefix(host, "http://")
	if idx := strings.Index(host, "/"); idx != -1 {
		host = host[:idx]
	}
	if idx := strings.Index(host, "?"); idx != -1 {
		host = host[:idx]
	}
	return host
}

// esEstructuraHTML determina si un cuerpo de respuesta contiene estructura o etiquetas de una página HTML.
func esEstructuraHTML(body []byte) bool {
	s := strings.ToLower(strings.TrimSpace(string(body)))
	return strings.Contains(s, "<html") || strings.Contains(s, "<!doctype html") || strings.Contains(s, "<body")
}

// esContenidoValido verifica si el cuerpo devuelto corresponde realmente al formato esperado del archivo sensible.
func esContenidoValido(ruta string, body []byte) bool {
	if len(body) == 0 {
		return false
	}
	content := string(body)
	contentLower := strings.ToLower(content)

	// Firmas comunes de WAF/bloqueo en texto plano
	firmasWAF := []string{
		"access denied", "forbidden", "unauthorized", "blocked", "transaction id",
		"security violation", "waf", "cloudflare", "activity detected",
	}
	for _, firma := range firmasWAF {
		if strings.Contains(contentLower, firma) {
			return false
		}
	}

	// Clasificar la validación según la extensión o el nombre de archivo
	switch {
	case strings.Contains(ruta, "/.env"):
		// Un archivo .env real debe tener al menos una línea con formato CLAVE=VALOR
		reEnv := regexp.MustCompile(`(?m)^[A-Za-z0-9_-]+\s*=\s*\S+`)
		return reEnv.Match(body)

	case ruta == "/.git/config":
		// Un config de git contiene secciones INI, típicamente [core]
		return strings.Contains(content, "[core]") || strings.Contains(content, "repositoryformatversion")

	case ruta == "/.git/HEAD":
		// HEAD de git apunta a una rama o commit, típicamente contiene ref: refs/heads/
		return strings.Contains(content, "ref: refs/heads/") || regexp.MustCompile(`^[0-9a-f]{40}`).Match(body)

	case ruta == "/.git/index":
		// Firma mágica del índice de git (DIRC)
		return len(body) >= 4 && body[0] == 0x44 && body[1] == 0x49 && body[2] == 0x52 && body[3] == 0x43

	case ruta == "/.DS_Store":
		// Firma mágica del archivo .DS_Store de macOS (típicamente contiene "bud1" o empieza por bytes 0x00 0x00 0x00 0x01)
		return strings.Contains(content, "bud1") || (len(body) >= 4 && body[0] == 0x00 && body[1] == 0x00 && body[2] == 0x00 && body[3] == 0x01)

	case strings.HasSuffix(ruta, ".sql"):
		// Dumps SQL deben contener comentarios SQL o sentencias DDL/DML comunes
		return strings.Contains(content, "--") || strings.Contains(content, "/*") ||
			strings.Contains(contentLower, "create table") || strings.Contains(contentLower, "insert into") ||
			strings.Contains(contentLower, "drop table")

	case strings.Contains(ruta, "wp-config") || strings.Contains(ruta, "database.php") || strings.Contains(ruta, "config.php"):
		// Archivos de configuración con credenciales hardcodeadas
		// Deben tener código PHP y patrones de credenciales/conexiones de base de datos
		tienePHP := strings.Contains(content, "<?") || strings.Contains(content, "<?php")
		tieneCreds := strings.Contains(content, "DB_PASSWORD") || strings.Contains(content, "DB_USER") ||
			strings.Contains(content, "DB_NAME") || strings.Contains(content, "DB_HOST") ||
			strings.Contains(contentLower, "mysql_connect") || strings.Contains(contentLower, "mysql_select_db") ||
			strings.Contains(contentLower, "pdo(") || strings.Contains(contentLower, "password") ||
			strings.Contains(contentLower, "passwd") || strings.Contains(content, "$db[") ||
			strings.Contains(content, "define(")
		return tienePHP && tieneCreds

	case strings.HasSuffix(ruta, ".php.bak") || strings.HasSuffix(ruta, ".php.old") || strings.HasSuffix(ruta, ".php.txt") || strings.HasSuffix(ruta, ".php~"):
		// Archivos PHP de backup generales: deben contener la marca de código de PHP
		return strings.Contains(content, "<?") || strings.Contains(content, "<?php")

	case ruta == "/phpinfo.php" || ruta == "/info.php":
		// Páginas phpinfo(): contienen firmas del sistema PHP
		return strings.Contains(content, "PHP Version") || strings.Contains(content, "phpinfo()") || strings.Contains(content, "PHP Logo")

	case ruta == "/phpmyadmin/":
		// Gestor phpMyAdmin
		return strings.Contains(content, "phpMyAdmin") || strings.Contains(content, "PMA_") || strings.Contains(contentLower, "pma_")

	case ruta == "/adminer.php":
		// Gestor Adminer
		return strings.Contains(content, "Adminer") || strings.Contains(contentLower, "adminer-")

	case strings.HasSuffix(ruta, ".zip"):
		// ZIP (PK\x03\x04)
		return len(body) >= 4 && body[0] == 0x50 && body[1] == 0x4B && body[2] == 0x03 && body[3] == 0x04

	case strings.HasSuffix(ruta, ".tar.gz"):
		// GZIP (0x1F, 0x8B)
		return len(body) >= 2 && body[0] == 0x1F && body[1] == 0x8B

	case strings.HasSuffix(ruta, ".rar"):
		// RAR (Rar!)
		return len(body) >= 4 && body[0] == 0x52 && body[1] == 0x61 && body[2] == 0x72 && body[3] == 0x21

	case strings.HasSuffix(ruta, ".7z"):
		// 7z (7z)
		return len(body) >= 4 && body[0] == 0x37 && body[1] == 0x7A && body[2] == 0xBC && body[3] == 0xAF

	case ruta == "/robots.txt":
		// robots.txt contiene directivas User-agent/Disallow/Allow
		if esEstructuraHTML(body) {
			return false
		}
		return strings.Contains(contentLower, "user-agent:") || strings.Contains(contentLower, "disallow:") || strings.Contains(contentLower, "allow:")

	case ruta == "/sitemap.xml":
		if esEstructuraHTML(body) {
			return false
		}
		return strings.Contains(contentLower, "<urlset") || strings.Contains(contentLower, "<sitemap")

	case ruta == "/.well-known/security.txt":
		if esEstructuraHTML(body) {
			return false
		}
		return strings.Contains(contentLower, "contact:") || strings.Contains(contentLower, "encryption:") || strings.Contains(contentLower, "preferred-languages:")

	default:
		// Si es cualquier otro archivo no-HTML general (ej. site.bak)
		if esEstructuraHTML(body) {
			return false
		}
	}

	return true
}
