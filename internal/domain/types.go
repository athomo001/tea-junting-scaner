// Package domain contiene las entidades de negocio de tjscan, congeladas según
// spec/03-modelo-de-datos.md. Son tipos de datos puros: la lógica que las produce
// vive en los paquetes correspondientes (recon, providers, scanner, checks, store).
package domain

import "time"

// TargetType distingue si el objetivo ingresado es un dominio o una IP.
type TargetType string

const (
	TargetTypeDomain TargetType = "domain"
	TargetTypeIP     TargetType = "ip"
)

// Target es el dominio o IP que se investiga. Un mismo Target acumula múltiples
// Run a lo largo del tiempo.
type Target struct {
	ID        int64
	Value     string
	Type      TargetType
	CreatedAt time.Time
}

// RunStatus refleja el estado de una investigación.
type RunStatus string

const (
	RunStatusRunning   RunStatus = "running"
	RunStatusCompleted RunStatus = "completed"
	RunStatusCancelled RunStatus = "cancelled"
	RunStatusFailed    RunStatus = "failed"
)

// CacheMode controla si una corrida lee/escribe la cache de fuentes externas
// (crt.sh, WHOIS, providers) — ver spec/05-reglas-de-negocio.md.
type CacheMode string

const (
	CacheModeEnabled  CacheMode = "enabled"
	CacheModeBypass   CacheMode = "bypass"
	CacheModeDisabled CacheMode = "disabled"
)

// Run es una ejecución de investigación sobre un Target.
type Run struct {
	ID                     int64
	TargetID               int64
	StartedAt              time.Time
	FinishedAt             *time.Time
	Status                 RunStatus
	ActiveScanEnabled      bool
	ActiveScanAuthorizedAt *time.Time
	ProvidersQueried       []string
	ChecksSelected         []string
	PortProfile            *string
	CacheMode              CacheMode
	Error                  *string
}

// AssetSource indica de dónde salió un Asset descubierto.
type AssetSource string

const (
	AssetSourceDNS    AssetSource = "dns"
	AssetSourceCrtSH  AssetSource = "crtsh"
	AssetSourceTLSSAN AssetSource = "tls-san"
	AssetSourceManual AssetSource = "manual"
	// AssetSourceProviderPrefix se concatena con el nombre del provider, ej. "provider:shodan".
	AssetSourceProviderPrefix = "provider:"
)

// Asset es un subdominio/host/IP descubierto, asociado a un Target.
type Asset struct {
	ID             int64
	TargetID       int64
	Hostname       *string
	IP             *string
	Source         AssetSource
	FirstSeenRunID int64
}

// Finding es un servicio encontrado por la fase de escaneo activo, sobre un Asset.
type Finding struct {
	ID             int64
	RunID          int64
	AssetID        int64
	Port           int
	Protocolo      string
	URL            string
	StatusHTTP     int
	Titulo         *string
	ServerHeader   *string
	ContentType    *string
	ResponseTimeMs int
}

// IntelProvider identifica la fuente externa de un IntelRecord. whois vive en
// recon/, no en providers/, pero reusa esta misma tabla (ver nota en
// spec/03-modelo-de-datos.md).
type IntelProvider string

const (
	IntelProviderWhois      IntelProvider = "whois"
	IntelProviderShodan     IntelProvider = "shodan"
	IntelProviderVirusTotal IntelProvider = "virustotal"
	IntelProviderAbuseIPDB  IntelProvider = "abuseipdb"
	IntelProviderHunterIO   IntelProvider = "hunterio"
	IntelProviderHIBP       IntelProvider = "hibp"
	IntelProviderDehashed   IntelProvider = "dehashed"
)

// IntelRecord es el dato crudo/normalizado devuelto por un provider externo
// (o por whois), sobre un Asset o sobre el Target completo (AssetID nil).
type IntelRecord struct {
	ID        int64
	RunID     int64
	AssetID   *int64
	Provider  IntelProvider
	Summary   []byte // JSON normalizado, ver ejemplos en spec/03-modelo-de-datos.md
	Raw       []byte // JSON crudo del provider, para inspección manual
	FromCache bool
	QueriedAt time.Time
}

// SignalCategory agrupa las señales derivadas del catálogo de
// spec/07-superficie-de-amenaza.md, más "breach" (generada por providers, no
// por un check propio — ver spec/03-modelo-de-datos.md).
type SignalCategory string

const (
	SignalCategoryEmail        SignalCategory = "email"
	SignalCategoryHeaders      SignalCategory = "headers"
	SignalCategorySRI          SignalCategory = "sri"
	SignalCategoryStorage      SignalCategory = "storage"
	SignalCategoryExposedPaths SignalCategory = "exposed_paths"
	SignalCategoryExposedPorts SignalCategory = "exposed_ports"
	SignalCategorySubtakeover  SignalCategory = "subtakeover"
	SignalCategoryTLS          SignalCategory = "tls"
	SignalCategoryTech         SignalCategory = "tech"
	SignalCategoryTyposquat    SignalCategory = "typosquat"
	SignalCategoryDorking      SignalCategory = "dorking"
	SignalCategoryThreatIntel  SignalCategory = "threat_intel"
	SignalCategoryBreach       SignalCategory = "breach"
)

// SignalSeverity es el nivel de urgencia de una Signal.
type SignalSeverity string

const (
	SeverityInfo   SignalSeverity = "info"
	SeverityLow    SignalSeverity = "low"
	SeverityMedium SignalSeverity = "medium"
	SeverityHigh   SignalSeverity = "high"
)

// Signal es una observación derivada (de un check o de un provider), separada
// deliberadamente de Finding (dato crudo de escaneo) e IntelRecord (dato crudo
// de una fuente externa).
type Signal struct {
	ID       int64
	RunID    int64
	AssetID  *int64
	Category SignalCategory
	Severity SignalSeverity
	Title    string
	Detail   []byte // JSON
	Passive  bool
}

// CacheEntry es una respuesta cruda cacheada de una fuente externa (ver
// spec/05-reglas-de-negocio.md). No cuelga de Run/Target: es transversal al
// historial de investigaciones.
type CacheEntry struct {
	Source    string
	CacheKey  string
	Value     []byte // JSON
	FetchedAt time.Time
	ExpiresAt time.Time
}
