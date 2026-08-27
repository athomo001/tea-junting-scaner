package web

import (
	"net/http"
	"strings"
)

// Lang es un idioma soportado por la interfaz — spec/06-ui-ux.md: "la
// interfaz soporta español e inglés desde v1".
type Lang string

const (
	LangES Lang = "es"
	LangEN Lang = "en"

	langCookieName = "tjscan_lang"
)

// strings_ es el único diccionario ES/EN — "todos los strings de la UI...
// salen de un archivo de traducción por idioma — nada de texto hardcodeado
// en los templates" (spec/06-ui-ux.md). Los datos crudos (dominios, IPs,
// JSON de providers, nombres de CVE) nunca pasan por acá.
var strings_ = map[string]map[Lang]string{
	"app_name":    {LangES: "Tea Junting Scanner", LangEN: "Tea Junting Scanner"},
	"nav_home":    {LangES: "Investigaciones", LangEN: "Investigations"},
	"nav_new":     {LangES: "Nueva investigación", LangEN: "New investigation"},
	"nav_config":  {LangES: "Configuración", LangEN: "Settings"},
	"footer_text": {LangES: "Tea Junting Scanner (tjscan) — threat hunting externo / attack surface management", LangEN: "Tea Junting Scanner (tjscan) — external threat hunting / attack surface management"},
	"theme_label": {LangES: "Tema", LangEN: "Theme"},
	"theme_light": {LangES: "claro", LangEN: "light"},
	"theme_dark":  {LangES: "oscuro", LangEN: "dark"},

	"home_title":             {LangES: "Investigaciones", LangEN: "Investigations"},
	"home_new_button":        {LangES: "Nueva investigación", LangEN: "New investigation"},
	"home_empty":             {LangES: "Todavía no investigaste ningún objetivo.", LangEN: "You haven't investigated any target yet."},
	"home_col_target":        {LangES: "Objetivo", LangEN: "Target"},
	"home_col_last_run":      {LangES: "Última corrida", LangEN: "Last run"},
	"home_col_assets":        {LangES: "Assets", LangEN: "Assets"},
	"home_col_status":        {LangES: "Estado", LangEN: "Status"},
	"home_col_actions":       {LangES: "", LangEN: ""},
	"home_view_history":      {LangES: "ver historial", LangEN: "view history"},
	"home_delete":            {LangES: "eliminar", LangEN: "delete"},
	"home_delete_confirm":    {LangES: "¿Eliminar esta investigación? Se borran todas sus corridas, assets y señales. No se puede deshacer.", LangEN: "Delete this investigation? All its runs, assets and signals will be removed. This cannot be undone."},
	"home_never_run":         {LangES: "sin corridas todavía", LangEN: "no runs yet"},
	"history_title":          {LangES: "Historial de", LangEN: "History for"},
	"history_col_started":    {LangES: "Inicio", LangEN: "Started"},
	"history_col_active":     {LangES: "Activo", LangEN: "Active"},
	"history_delete":         {LangES: "eliminar", LangEN: "delete"},
	"history_delete_confirm": {LangES: "¿Eliminar esta corrida del histórico? No se puede deshacer.", LangEN: "Delete this run from history? This cannot be undone."},
	"history_compare":        {LangES: "comparar", LangEN: "compare"},
	"history_back_home":      {LangES: "← todos los objetivos", LangEN: "← all targets"},

	"new_title":                    {LangES: "Nueva investigación", LangEN: "New investigation"},
	"new_target_label":             {LangES: "Dominio o IP a investigar", LangEN: "Domain or IP to investigate"},
	"new_target_hint":              {LangES: "ej. example.com o 203.0.113.10", LangEN: "e.g. example.com or 203.0.113.10"},
	"new_providers_title":          {LangES: "Providers de intel externa", LangEN: "External intel providers"},
	"new_provider_configured":      {LangES: "configurado", LangEN: "configured"},
	"new_provider_missing_key":     {LangES: "sin API key", LangEN: "no API key"},
	"new_checks_title":             {LangES: "¿Qué querés analizar?", LangEN: "What do you want to analyze?"},
	"new_passive_section":          {LangES: "Pasivo (siempre corre)", LangEN: "Passive (always runs)"},
	"new_select_all":               {LangES: "Seleccionar todo", LangEN: "Select all"},
	"new_check_email":              {LangES: "Seguridad de correo (SPF/DMARC/DKIM/MTA-STS)", LangEN: "Email security (SPF/DMARC/DKIM/MTA-STS)"},
	"new_check_subtakeover":        {LangES: "Posible toma de subdominios (candidatos)", LangEN: "Possible subdomain takeover (candidates)"},
	"new_check_typosquat":          {LangES: "Dominios similares (typosquatting)", LangEN: "Similar domains (typosquatting)"},
	"new_check_dorking":            {LangES: "Documentos/secretos expuestos (dorking, opcional)", LangEN: "Exposed documents/secrets (dorking, optional)"},
	"new_check_dorking_hint":       {LangES: "necesita al menos una key: Google CSE, Brave o GitHub", LangEN: "needs at least one key: Google CSE, Brave or GitHub"},
	"new_check_threat_intel":       {LangES: "Cruce contra amenazas conocidas (CISA KEV / abuse.ch)", LangEN: "Cross-check against known threats (CISA KEV / abuse.ch)"},
	"new_active_section":           {LangES: "Activo", LangEN: "Active"},
	"new_active_toggle":            {LangES: "Incluir escaneo activo", LangEN: "Include active scan"},
	"new_check_ports":              {LangES: "Escaneo de puertos + fingerprint HTTP", LangEN: "Port scan + HTTP fingerprint"},
	"new_check_headers":            {LangES: "Cabeceras de seguridad + SRI + tecnología", LangEN: "Security headers + SRI + technology"},
	"new_check_headers_hint":       {LangES: "necesita \"Escaneo de puertos\" marcado", LangEN: "needs \"Port scan\" checked"},
	"new_check_storage":            {LangES: "Almacenamiento en la nube expuesto", LangEN: "Exposed cloud storage"},
	"new_check_exposed_paths":      {LangES: "Rutas comunes expuestas", LangEN: "Common exposed paths"},
	"new_check_subtakeover_active": {LangES: "Confirmar toma de subdominios", LangEN: "Confirm subdomain takeover"},
	"new_check_tls":                {LangES: "Postura TLS/certificado", LangEN: "TLS/certificate posture"},
	"new_port_profile_label":       {LangES: "Perfil de puertos", LangEN: "Port profile"},
	"new_port_profile_count":       {LangES: "puertos", LangEN: "ports"},
	"new_authorize_label":          {LangES: "Confirmo que estoy autorizado para escanear activamente este objetivo", LangEN: "I confirm I am authorized to actively scan this target"},
	"new_tls_warning":              {LangES: "La verificación de certificado TLS está deshabilitada durante el escaneo activo.", LangEN: "TLS certificate verification is disabled during active scanning."},
	"new_advanced_options":         {LangES: "Opciones avanzadas", LangEN: "Advanced options"},
	"new_cache_mode_label":         {LangES: "Modo de cache", LangEN: "Cache mode"},
	"new_cache_enabled":            {LangES: "enabled — usa una respuesta reciente si existe, si no consulta y guarda", LangEN: "enabled — uses a fresh cached response if any, otherwise queries and stores"},
	"new_cache_bypass":             {LangES: "bypass — fuerza una consulta real esta corrida, igual actualiza la cache", LangEN: "bypass — forces a real query this run, still updates the cache"},
	"new_cache_disabled":           {LangES: "disabled — no lee ni escribe cache, siempre consulta fresco", LangEN: "disabled — never reads or writes cache, always queries fresh"},
	"new_submit":                   {LangES: "Iniciar investigación", LangEN: "Start investigation"},
	"new_error_target_required":    {LangES: "Ingresá un dominio o IP.", LangEN: "Enter a domain or IP."},

	"progress_title":          {LangES: "Investigación en curso", LangEN: "Investigation in progress"},
	"progress_cancel":         {LangES: "Cancelar", LangEN: "Cancel"},
	"progress_cancel_confirm": {LangES: "¿Cancelar esta investigación? Lo ya encontrado se conserva.", LangEN: "Cancel this investigation? What was already found is kept."},
	"progress_waiting":        {LangES: "esperando resultados…", LangEN: "waiting for results…"},
	"progress_view_detail":    {LangES: "ver detalle completo →", LangEN: "view full detail →"},

	"sev_high":   {LangES: "altas", LangEN: "high"},
	"sev_medium": {LangES: "medias", LangEN: "medium"},
	"sev_low":    {LangES: "bajas", LangEN: "low"},
	"sev_info":   {LangES: "informativas", LangEN: "info"},

	"detail_meta_started":         {LangES: "Inicio", LangEN: "Started"},
	"detail_meta_duration":        {LangES: "Duración", LangEN: "Duration"},
	"detail_meta_providers":       {LangES: "Providers consultados", LangEN: "Providers queried"},
	"detail_meta_active_scan":     {LangES: "Escaneo activo", LangEN: "Active scan"},
	"detail_meta_active_scan_yes": {LangES: "sí, perfil", LangEN: "yes, profile"},
	"detail_meta_active_scan_no":  {LangES: "no", LangEN: "no"},
	"detail_meta_whois":           {LangES: "WHOIS", LangEN: "WHOIS"},
	"detail_signals_summary":      {LangES: "Resumen de señales", LangEN: "Signal summary"},
	"detail_signals_none":         {LangES: "sin señales", LangEN: "no signals"},
	"detail_filter_clear":         {LangES: "ver todo", LangEN: "show all"},
	"detail_intel_target":         {LangES: "Intel del objetivo", LangEN: "Target intel"},
	"detail_findings_by_type_title":   {LangES: "Hallazgos por tipo", LangEN: "Findings by type"},
	"detail_findings_by_type_affects": {LangES: "assets afectados", LangEN: "affected assets"},
	"detail_assets_title":         {LangES: "Assets", LangEN: "Assets"},
	"detail_assets_none":          {LangES: "No se descubrió ningún asset nuevo en esta corrida.", LangEN: "No new asset was discovered in this run."},
	"detail_findings_title":       {LangES: "Puertos/servicios", LangEN: "Ports/services"},
	"detail_port_col_port":        {LangES: "Puerto", LangEN: "Port"},
	"detail_port_col_state":       {LangES: "Estado", LangEN: "State"},
	"detail_port_col_service":     {LangES: "Servicio", LangEN: "Service"},
	"detail_port_col_detail":      {LangES: "Detalle", LangEN: "Detail"},
	"detail_port_col_tls":         {LangES: "TLS", LangEN: "TLS"},
	"detail_port_state_open":      {LangES: "abierto", LangEN: "open"},
	"detail_tls_ok":               {LangES: "revisado, sin hallazgos", LangEN: "checked, no findings"},
	"detail_tls_not_checked":      {LangES: "no revisado (requiere escaneo activo)", LangEN: "not checked (requires active scan)"},
	"detail_active_scan_off_notice": {LangES: "Esta corrida no incluyó escaneo activo: puertos, TLS/certificado y cabeceras no fueron revisados.", LangEN: "This run did not include an active scan: ports, TLS/certificate and headers were not checked."},
	"detail_active_scan_off_cta":  {LangES: "Repetir con escaneo activo →", LangEN: "Re-run with active scan →"},
	"detail_signals_title":        {LangES: "Señales", LangEN: "Signals"},
	"detail_intel_title":          {LangES: "Intel", LangEN: "Intel"},
	"detail_raw_json":             {LangES: "JSON crudo", LangEN: "Raw JSON"},
	"detail_export":               {LangES: "Exportar", LangEN: "Export"},
	"detail_compare":              {LangES: "Comparar con otra investigación", LangEN: "Compare with another investigation"},
	"detail_view_console":         {LangES: "Ver log completo de la corrida", LangEN: "View full run log"},
	"detail_warnings":             {LangES: "Advertencias", LangEN: "Warnings"},
	"detail_from_cache":           {LangES: "desde cache", LangEN: "from cache"},

	"diff_title":            {LangES: "Comparar investigaciones", LangEN: "Compare investigations"},
	"diff_from":             {LangES: "Desde", LangEN: "From"},
	"diff_to":               {LangES: "Hasta", LangEN: "To"},
	"diff_submit":           {LangES: "Comparar", LangEN: "Compare"},
	"diff_assets_new":       {LangES: "Assets nuevos", LangEN: "New assets"},
	"diff_assets_gone":      {LangES: "Assets desaparecidos", LangEN: "Disappeared assets"},
	"diff_ports_new":        {LangES: "Puertos nuevos", LangEN: "New ports"},
	"diff_ports_closed":     {LangES: "Puertos cerrados", LangEN: "Closed ports"},
	"diff_intel_changed":    {LangES: "Intel cambiada", LangEN: "Changed intel"},
	"diff_signals_new":      {LangES: "Señales nuevas", LangEN: "New signals"},
	"diff_signals_resolved": {LangES: "Señales resueltas", LangEN: "Resolved signals"},
	"diff_not_comparable":   {LangES: "Categorías no comparables entre estas corridas (selección de checks distinta)", LangEN: "Categories not comparable between these runs (different check selection)"},
	"diff_empty_section":    {LangES: "sin cambios", LangEN: "no changes"},
	"diff_pick_target":      {LangES: "Elegí un objetivo con al menos dos investigaciones para compararlas.", LangEN: "Pick a target with at least two investigations to compare them."},

	"config_title":               {LangES: "Configuración", LangEN: "Settings"},
	"config_providers_title":     {LangES: "Estado de providers", LangEN: "Provider status"},
	"config_providers_hint":      {LangES: "\"configurada\" solo indica si la variable de entorno de la API key está presente — nunca se muestra el valor.", LangEN: "\"configured\" only means the API key environment variable is present — the value is never shown."},
	"config_port_profiles_title": {LangES: "Perfiles de puertos (solo lectura)", LangEN: "Port profiles (read-only)"},
	"config_yes":                 {LangES: "sí", LangEN: "yes"},
	"config_no":                  {LangES: "no", LangEN: "no"},

	// Carga de API keys desde la web (Fase 9, pedido explícito fuera de
	// spec — ver internal/settings/settings.go para el desvío documentado).
	"config_settings_title":             {LangES: "API keys", LangEN: "API keys"},
	"config_settings_hint":              {LangES: "Se guardan en la base de datos de este servidor — pisan a la variable de entorno equivalente si la hubiera. El valor nunca se muestra una vez guardado; dejar un campo en blanco no lo borra, usá \"eliminar\".", LangEN: "Stored in this server's database — they override the equivalent environment variable if any. The value is never shown again once saved; leaving a field blank does not clear it, use \"remove\"."},
	"config_settings_saved":             {LangES: "Guardado.", LangEN: "Saved."},
	"config_settings_placeholder_set":   {LangES: "(configurada — dejar en blanco para no tocarla)", LangEN: "(configured — leave blank to keep it)"},
	"config_settings_placeholder_unset": {LangES: "sin configurar", LangEN: "not configured"},
	"config_settings_source_ui":         {LangES: "guardada acá", LangEN: "saved here"},
	"config_settings_source_env":        {LangES: "por variable de entorno", LangEN: "from environment variable"},
	"config_settings_remove_confirm":    {LangES: "¿Quitar esta key guardada? Si hay una variable de entorno con el mismo nombre, va a volver a usarse.", LangEN: "Remove this saved key? If an environment variable with the same name exists, it will be used again."},
	"config_settings_save":              {LangES: "Guardar", LangEN: "Save"},

	"err_run_not_found": {LangES: "No se encontró esa investigación.", LangEN: "That investigation was not found."},
	"err_generic":       {LangES: "Algo salió mal.", LangEN: "Something went wrong."},
}

// T busca key en el diccionario para lang — una clave ausente devuelve la
// clave misma entre corchetes (nunca un template roto ni un string vacío
// silencioso: un `[clave_faltante]` visible en pantalla durante desarrollo
// es preferible a un hueco invisible).
func T(lang Lang, key string) string {
	entry, ok := strings_[key]
	if !ok {
		return "[" + key + "]"
	}
	val, ok := entry[lang]
	if !ok {
		return entry[LangES]
	}
	return val
}

// resolveLang decide el idioma de esta request — spec/06-ui-ux.md: cookie
// primero (preferencia ya elegida a mano persiste entre sesiones),
// Accept-Language como fallback de la primera visita, español si ninguno de
// los dos aplica. Nunca depende únicamente de la detección automática: el
// selector de idioma (ver setLangCookie) siempre puede overridearla.
func resolveLang(r *http.Request) Lang {
	if c, err := r.Cookie(langCookieName); err == nil {
		if l := parseLang(c.Value); l != "" {
			return l
		}
	}
	if l := parseLang(acceptLanguagePrimary(r.Header.Get("Accept-Language"))); l != "" {
		return l
	}
	return LangES
}

func parseLang(v string) Lang {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "es":
		return LangES
	case "en":
		return LangEN
	default:
		return ""
	}
}

// acceptLanguagePrimary toma el primer idioma de un header Accept-Language
// (ej. "en-US,en;q=0.9,es;q=0.8" -> "en") sin necesitar un parser de pesos
// completo — solo se usa como fallback de primera visita, no como fuente de
// verdad continua (spec: la cookie manda apenas el usuario elige a mano).
func acceptLanguagePrimary(header string) string {
	primero := strings.Split(header, ",")
	if len(primero) == 0 {
		return ""
	}
	tag := strings.TrimSpace(strings.Split(primero[0], ";")[0])
	if i := strings.Index(tag, "-"); i > 0 {
		tag = tag[:i]
	}
	return tag
}

// setLangCookie persiste la preferencia de idioma elegida a mano — 1 año,
// para que sobreviva entre sesiones (spec: "no se resetea entre sesiones ni
// entre investigaciones").
func setLangCookie(w http.ResponseWriter, lang Lang) {
	http.SetCookie(w, &http.Cookie{
		Name: langCookieName, Value: string(lang), Path: "/", MaxAge: 365 * 24 * 3600, SameSite: http.SameSiteLaxMode,
	})
}
