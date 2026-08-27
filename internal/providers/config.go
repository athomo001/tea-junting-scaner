// Package providers implementa las fuentes externas conectables (Shodan,
// VirusTotal, AbuseIPDB, Hunter.io, HIBP, Dehashed) — cada una implementa
// Provider (o, para HIBP, el caso particular documentado en hibp.go) y se
// registra en registry.go. Agregar una fuente nueva no toca recon/scanner/
// store/api/web (spec/02-arquitectura.md).
package providers

import "os"

// Config son las credenciales de todos los providers, leídas una sola vez
// desde variables de entorno — nunca de un archivo commiteado ni de la base
// de datos, no se loguean ni se devuelven en ninguna respuesta más allá de
// "configurada: sí/no" (spec/02-arquitectura.md, "Manejo de credenciales").
type Config struct {
	ShodanAPIKey     string
	VirusTotalAPIKey string
	AbuseIPDBAPIKey  string
	HunterAPIKey     string
	HIBPAPIKey       string
	DehashedEmail    string
	DehashedAPIKey   string
}

// ConfigFromEnv lee las credenciales de las variables de entorno TJSCAN_*
// (spec/02-arquitectura.md).
func ConfigFromEnv() Config {
	return Config{
		ShodanAPIKey:     os.Getenv("TJSCAN_SHODAN_API_KEY"),
		VirusTotalAPIKey: os.Getenv("TJSCAN_VIRUSTOTAL_API_KEY"),
		AbuseIPDBAPIKey:  os.Getenv("TJSCAN_ABUSEIPDB_API_KEY"),
		HunterAPIKey:     os.Getenv("TJSCAN_HUNTER_API_KEY"),
		HIBPAPIKey:       os.Getenv("TJSCAN_HIBP_API_KEY"),
		DehashedEmail:    os.Getenv("TJSCAN_DEHASHED_EMAIL"),
		DehashedAPIKey:   os.Getenv("TJSCAN_DEHASHED_API_KEY"),
	}
}
