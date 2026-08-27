// Package checks implementa el catálogo de señales de superficie de ataque
// de spec/07-superficie-de-amenaza.md — cada chequeo produce cero o más
// domain.Signal. A diferencia de los checks activos de la Fase 5 (funciones
// puras sobre una respuesta HTTP ya obtenida), los chequeos pasivos de esta
// fase (emailsec/subtakeover/typosquat/dorking/threatintel) hacen su propio
// I/O — ver la nota de "Estrategia de tests (TDD)" en
// spec/02-arquitectura.md.
package checks

import "os"

// Config agrupa las API keys/tokens opcionales de los backends externos que
// usan dorking.go y threatintel.go — mismo criterio que providers.Config
// (spec/02-arquitectura.md, "Manejo de credenciales"): se leen solo de
// variables de entorno, nunca de un archivo commiteado ni de la base de
// datos; un backend sin key configurada se omite en silencio
// (spec/05-reglas-de-negocio.md).
type Config struct {
	GoogleCSEAPIKey   string
	GoogleCSECX       string
	BraveSearchAPIKey string
	GitHubToken       string
	// ThreatFoxAuthKey / URLhausAuthKey: abuse.ch empezó a exigir un
	// Auth-Key gratuito (registro en auth.abuse.ch) incluso para sus
	// endpoints antes públicos — spec/07-superficie-de-amenaza.md sección K
	// asumía "sin ninguna key" para los tres feeds; verificado contra la
	// documentación real de abuse.ch al implementar (política cambiada
	// después de escrito el spec), Feodo Tracker es el único que sigue sin
	// auth. Ver nota de desvío en ese documento.
	ThreatFoxAuthKey string
	URLhausAuthKey   string
}

// ConfigFromEnv lee la configuración de checks desde variables de entorno —
// mismo prefijo TJSCAN_ que providers.ConfigFromEnv.
func ConfigFromEnv() Config {
	return Config{
		GoogleCSEAPIKey:   os.Getenv("TJSCAN_GOOGLE_CSE_API_KEY"),
		GoogleCSECX:       os.Getenv("TJSCAN_GOOGLE_CSE_CX"),
		BraveSearchAPIKey: os.Getenv("TJSCAN_BRAVE_SEARCH_API_KEY"),
		GitHubToken:       os.Getenv("TJSCAN_GITHUB_TOKEN"),
		ThreatFoxAuthKey:  os.Getenv("TJSCAN_THREATFOX_AUTH_KEY"),
		URLhausAuthKey:    os.Getenv("TJSCAN_URLHAUS_AUTH_KEY"),
	}
}

// CategoriasSeleccionables son los nombres válidos para --checks/checks[]
// (spec/05-reglas-de-negocio.md, "Selección de chequeos") — mismos nombres
// que domain.SignalCategory salvo "ports" (no genera Signal propio, es el
// scanner) y sin "breach" (la generan providers, no es una categoría
// seleccionable de checks/). Categorías de fases futuras (headers/sri/tls/
// tech/storage/exposed_paths/ports) ya están acá aunque todavía no exista
// ningún chequeo que las produzca — pedirlas hoy no es un error, simplemente
// no producen nada aún (spec/08, independencia de fases).
var CategoriasSeleccionables = map[string]bool{
	"ports":         true,
	"email":         true,
	"headers":       true,
	"sri":           true,
	"storage":       true,
	"exposed_paths": true,
	"subtakeover":   true,
	"tls":           true,
	"tech":          true,
	"typosquat":     true,
	"dorking":       true,
	"threat_intel":  true,
}
