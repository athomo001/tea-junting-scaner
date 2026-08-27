// Package web sirve la interfaz gráfica de tjscan (spec/06-ui-ux.md) —
// html/template + htmx + Alpine.js vendorizados, sin build de Node. Nunca
// importa store/runner/recon/etc. directamente (spec/02-arquitectura.md:
// "web solo llama a api"): toda lectura/escritura pasa por apiClient, que
// invoca el router de api/ en proceso.
package web

import (
	"embed"
	"errors"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

//go:embed templates/*.html
var templatesFS embed.FS

//go:embed static
var staticFS embed.FS

var funcMap = template.FuncMap{
	"t": T,
	"contains": func(list []string, v string) bool {
		for _, x := range list {
			if x == v {
				return true
			}
		}
		return false
	},
	"langURL": func(path string, lang Lang) string {
		return "/lang?lang=" + string(lang) + "&redirect=" + url.QueryEscape(path)
	},
	"portRows":      portRows,
	"tlsChecked":    tlsChecked,
	"intelBadge":    intelBadge,
	"findingGroups": findingGroups,
}

// page parsea layout.html + un archivo de contenido puntual en un
// *template.Template propio — cada pantalla se parsea por separado (en vez
// de un único template.ParseGlob con todo junto) porque html/template exige
// que {{define "content"}} sea único *dentro del mismo Template*: si las 6
// pantallas compartieran un solo namespace, la última definición de
// "content" pisaría a las demás. Con un Template por página, cada una tiene
// su propio namespace y "content" no colisiona entre pantallas.
func page(name string) *template.Template {
	return template.Must(template.New("layout.html").Funcs(funcMap).ParseFS(templatesFS, "templates/layout.html", "templates/"+name))
}

var (
	tmplHome     = page("home.html")
	tmplHistory  = page("history.html")
	tmplNewRun   = page("new_run.html")
	tmplProgress = page("progress.html")
	tmplDetail   = page("detail.html")
	tmplDiff     = page("diff.html")
	tmplConfig   = page("config.html")
)

// Handlers agrupa las dependencias de la capa web — un único campo, el
// http.Handler de api/ (normalmente api.NewRouter(deps)), invocado en
// proceso vía apiClient.
type Handlers struct {
	api apiClient
}

// New arma el router de la web — apiHandler es el router de api/
// (api.NewRouter(deps)); recibirlo como http.Handler (no runner.Deps
// directo) es justamente lo que hace cumplible "web solo llama a api" en
// tiempo de compilación: este paquete no puede importar internal/runner ni
// internal/store, así que no tiene forma de leer datos que no sea a través
// de este handler.
func New(apiHandler http.Handler) http.Handler {
	h := &Handlers{api: apiClient{handler: apiHandler}}
	mux := http.NewServeMux()

	mux.HandleFunc("GET /", h.home)
	mux.HandleFunc("GET /targets/{id}", h.targetHistory)
	mux.HandleFunc("GET /runs/new", h.newRunForm)
	mux.HandleFunc("POST /runs", h.createRun)
	mux.HandleFunc("GET /runs/{id}", h.runDetail)
	mux.HandleFunc("GET /diff", h.diff)
	mux.HandleFunc("GET /config", h.config)
	mux.HandleFunc("POST /config/settings", h.saveSettings)
	mux.HandleFunc("GET /lang", h.setLang)

	staticSub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err) // los assets están embebidos en el binario — un error acá es un error de build, no de runtime
	}
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(staticSub)))

	return mux
}

// renderPage ejecuta layout.html (que a su vez invoca {{template "content" .}},
// resuelto contra el archivo de contenido con el que se parseó tmpl) —
// único punto de escritura de HTML de todas las pantallas.
func renderPage(w http.ResponseWriter, tmpl *template.Template, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, "layout.html", data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// Base es el campo común a los datos de cada pantalla — layout.html lo
// necesita para el selector de idioma/tema y la navegación activa.
type Base struct {
	Lang Lang
	Nav  string // "home" | "new" | "config" | "" — para marcar el link activo del header
	Path string // r.URL.RequestURI() — a dónde volver tras cambiar de idioma
}

func newBase(r *http.Request, nav string) Base {
	return Base{Lang: resolveLang(r), Nav: nav, Path: r.URL.RequestURI()}
}

// writeErrorPage traduce un error de apiClient a una respuesta HTTP simple
// — web/ no tiene (todavía) una plantilla de error dedicada por pantalla
// (fuera del alcance de v1, spec/02-arquitectura.md: "web... se verifica a
// mano en navegador, no hay suite de UI automatizada"); usa el status real
// de la API cuando el error viene de ahí (*apiError), 500 genérico si no.
func writeErrorPage(w http.ResponseWriter, r *http.Request, err error) {
	status := http.StatusInternalServerError
	var apiErr *apiError
	if errors.As(err, &apiErr) {
		status = apiErr.Status
	}
	http.Error(w, err.Error(), status)
}

// itoa formatea un ID para armar rutas (/targets/{id}, /runs/{id}) en los
// templates y en los redirects server-side.
func itoa(id int64) string {
	return strconv.FormatInt(id, 10)
}

// setLang persiste el idioma elegido a mano (spec/06-ui-ux.md: el usuario
// puede cambiarlo en cualquier momento) y vuelve a la página de origen —
// redirect se valida contra open-redirect (debe ser un path propio, nunca
// una URL absoluta ni "//host").
func (h *Handlers) setLang(w http.ResponseWriter, r *http.Request) {
	lang := parseLang(r.URL.Query().Get("lang"))
	if lang == "" {
		lang = LangES
	}
	setLangCookie(w, lang)

	redirectTo := r.URL.Query().Get("redirect")
	if redirectTo == "" || !strings.HasPrefix(redirectTo, "/") || strings.HasPrefix(redirectTo, "//") {
		redirectTo = "/"
	}
	http.Redirect(w, r, redirectTo, http.StatusSeeOther)
}
