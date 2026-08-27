package web

import (
	"encoding/json"
	"net/http"
	"net/url"
)

// settingFieldMeta empareja una key persistible (internal/settings) con la
// etiqueta legible que muestra el formulario — mismo orden que
// settings.AllKeys() en internal/settings/settings.go.
type settingFieldMeta struct {
	Key   string
	Label string
}

var settingFields = []settingFieldMeta{
	{"TJSCAN_SHODAN_API_KEY", "Shodan"},
	{"TJSCAN_VIRUSTOTAL_API_KEY", "VirusTotal"},
	{"TJSCAN_ABUSEIPDB_API_KEY", "AbuseIPDB"},
	{"TJSCAN_HUNTER_API_KEY", "Hunter.io"},
	{"TJSCAN_HIBP_API_KEY", "Have I Been Pwned"},
	{"TJSCAN_DEHASHED_EMAIL", "Dehashed — email de cuenta"},
	{"TJSCAN_DEHASHED_API_KEY", "Dehashed — API key"},
	{"TJSCAN_GOOGLE_CSE_API_KEY", "Google CSE — API key (dorking)"},
	{"TJSCAN_GOOGLE_CSE_CX", "Google CSE — CX (dorking)"},
	{"TJSCAN_BRAVE_SEARCH_API_KEY", "Brave Search (dorking)"},
	{"TJSCAN_GITHUB_TOKEN", "GitHub token (dorking)"},
	{"TJSCAN_THREATFOX_AUTH_KEY", "ThreatFox Auth-Key (threat_intel)"},
	{"TJSCAN_URLHAUS_AUTH_KEY", "URLhaus Auth-Key (threat_intel)"},
}

// settingFieldView es un campo del formulario ya cruzado con su status
// actual — Configured/Source vienen de GET /api/v1/settings.
type settingFieldView struct {
	settingFieldMeta
	Configured bool
	Source     string
}

// configData alimenta templates/config.html — spec/06-ui-ux.md, pantalla 6,
// con el agregado de la Fase 9 (carga de API keys desde la web, ver
// internal/settings/settings.go para el desvío documentado respecto del
// spec original de esa pantalla, que la pedía de solo lectura).
type configData struct {
	Base
	Providers     []apiProvider
	PortProfiles  []apiPortProfile
	SettingFields []settingFieldView
	SettingsError string
	SettingsSaved bool
}

func (h *Handlers) config(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var providers []apiProvider
	if _, err := h.api.get(ctx, "/api/v1/providers", &providers); err != nil {
		writeErrorPage(w, r, err)
		return
	}
	var profiles []apiPortProfile
	if _, err := h.api.get(ctx, "/api/v1/port-profiles", &profiles); err != nil {
		writeErrorPage(w, r, err)
		return
	}
	var statuses []apiSettingStatus
	if _, err := h.api.get(ctx, "/api/v1/settings", &statuses); err != nil {
		writeErrorPage(w, r, err)
		return
	}
	byKey := make(map[string]apiSettingStatus, len(statuses))
	for _, s := range statuses {
		byKey[s.Key] = s
	}
	fields := make([]settingFieldView, 0, len(settingFields))
	for _, meta := range settingFields {
		st := byKey[meta.Key]
		fields = append(fields, settingFieldView{settingFieldMeta: meta, Configured: st.Configured, Source: st.Source})
	}

	renderPage(w, tmplConfig, configData{
		Base: newBase(r, "config"), Providers: providers, PortProfiles: profiles, SettingFields: fields,
		SettingsError: r.URL.Query().Get("error"), SettingsSaved: r.URL.Query().Get("saved") == "1",
	})
}

// saveSettings es el proxy server-side de POST /config/settings (formulario
// HTML) hacia POST /api/v1/settings (JSON) — mismo criterio que
// screens_new_run.go/createRun: evita vendorizar la extensión json-enc de
// htmx solo para este formulario.
func (h *Handlers) saveSettings(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	values := make(map[string]string, len(settingFields))
	for _, meta := range settingFields {
		values[meta.Key] = r.FormValue(meta.Key)
	}
	body, err := json.Marshal(values)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if _, err := h.api.post(r.Context(), "/api/v1/settings", body, nil); err != nil {
		q := url.Values{}
		q.Set("error", errorMessage(err))
		http.Redirect(w, r, "/config?"+q.Encode(), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/config?saved=1", http.StatusSeeOther)
}
