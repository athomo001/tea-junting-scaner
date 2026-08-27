package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"

	"tjscan/internal/checks"
	"tjscan/internal/domain"
	"tjscan/internal/recon"
	"tjscan/internal/scanner"
)

// ErrActiveScanNotAuthorized se devuelve cuando se pide escaneo activo
// (ActiveScanEnabled=true) sin autorización explícita (Authorized=true) —
// spec/05-reglas-de-negocio.md, "Regla central": CLI exige --active +
// --i-am-authorized, web exige el checkbox de confirmación. La capa de
// api/cli lo mapea al código de error `active_scan_not_authorized`
// (spec/04-api-y-cli.md).
var ErrActiveScanNotAuthorized = errors.New("escaneo activo pedido sin autorización explícita")

// ErrPortProfileDesconocido se devuelve cuando --port-profile pide un
// nombre fuera de rapido|normal|desarrollo|exhaustivo.
var ErrPortProfileDesconocido = errors.New("perfil de puertos desconocido")

const defaultPortProfile = scanner.PortProfileNormal

func validarEscaneoActivo(params RunParams) (scanner.PortProfile, error) {
	if !params.ActiveScanEnabled {
		return "", nil
	}
	if !params.Authorized {
		return "", ErrActiveScanNotAuthorized
	}
	if params.PortProfile == "" {
		return defaultPortProfile, nil
	}
	if !scanner.EsPortProfileValido(params.PortProfile) {
		return "", fmt.Errorf("%w: %s", ErrPortProfileDesconocido, params.PortProfile)
	}
	return scanner.PortProfile(params.PortProfile), nil
}

// consultarEscaneoActivo corre el pre-filtro TCP + fingerprint HTTP sobre
// los Asset ya descubiertos por el recon pasivo (spec/02-arquitectura.md,
// paso 4 de "El flujo de un run"), y sobre cada respuesta obtenida corre los
// checks activos de la Fase 5 (spec/07-superficie-de-amenaza.md, secciones
// B/C/D/E/F/G/H/L) — dial pinned a la IP ya conocida de cada Asset, nunca
// vuelve a resolver el hostname (SSRF/DNS-rebinding, spec/05). Un Asset cuya
// IP no es ruteable (ej. un SAN de TLS que resolvió a una IP interna) se
// excluye del escaneo con una Signal informativa en vez de un Finding —
// mismo criterio que spec/05-reglas-de-negocio.md, sección "Validación de
// target". checksSeleccionados es el --checks de esta corrida: headers/sri/
// tech/tls/storage/exposed_paths/subtakeover se saltean si no fueron
// pedidos (default: todos).
func consultarEscaneoActivo(ctx context.Context, deps Deps, target domain.Target, run domain.Run, assets []domain.Asset, perfil scanner.PortProfile, checksSeleccionados []string) error {
	cargarPerfiles := deps.PortProfiles
	if cargarPerfiles == nil {
		cargarPerfiles = scanner.CargarPerfilesPuertos
	}
	perfiles, err := cargarPerfiles()
	if err != nil {
		return fmt.Errorf("escaneo activo: %w", err)
	}
	puertos := perfiles[perfil]

	// persistCtx (sin cancelar) se usa para escribir en el store — nunca
	// para el pre-filtro/httpprobe/checks en sí, que sí deben respetar la
	// cancelación (spec/05: "detiene nuevas consultas/conexiones"). Sin
	// esto, si ctx se cancela a mitad del escaneo (Ctrl+C), lo ya
	// encontrado antes de ese punto no podría guardarse — justo lo
	// contrario de "conserva todo lo ya recolectado" (spec/05,
	// "Cancelación").
	persistCtx := context.WithoutCancel(ctx)

	var errs []error
	registrar := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}

	assetPorID := make(map[int64]domain.Asset, len(assets))
	hostnamesConocidos := make(map[string]bool, len(assets))
	for i := range assets {
		a := assets[i]
		assetPorID[a.ID] = a
		if a.Hostname != nil {
			hostnamesConocidos[strings.ToLower(*a.Hostname)] = true
		}
	}

	var targets []scanner.ScanTarget
	for i := range assets {
		a := assets[i]
		if a.IP == nil {
			continue
		}
		ip := net.ParseIP(*a.IP)
		if ip == nil || recon.EsIPNoRuteable(ip) {
			registrar(persistirSignals(persistCtx, deps, run, []domain.Signal{{
				AssetID: &a.ID, Category: domain.SignalCategoryTech, Severity: domain.SeverityInfo,
				Title: "Asset resuelve a IP no ruteable — excluido del escaneo activo",
				// Passive: true — generar esta señal no le manda ningún
				// paquete al objetivo, es exactamente lo contrario: es la
				// señal que existe para EVITAR tocarlo (spec/03-modelo-de-datos.md
				// define Passive como "se obtuvo sin tocar el objetivo").
				Detail: []byte(`{}`), Passive: true,
			}}))
			continue
		}

		hostname := ""
		if a.Hostname != nil {
			hostname = *a.Hostname
		}
		targets = append(targets, scanner.ScanTarget{AssetID: a.ID, IP: *a.IP, Hostname: hostname, Puertos: puertos})
	}

	// "ports" es su propia categoría de --checks (spec/05-reglas-de-negocio.md,
	// "Selección de chequeos": "ports... el propio escaneo de puertos/HTTP,
	// que no es un check de 07 pero se selecciona con el mismo mecanismo"),
	// distinta de --active (que solo autoriza tocar el objetivo). Si no fue
	// pedida, no hay Finding sobre el que correr headers/sri/tech/tls (que
	// "se computan sobre la respuesta HTTP que descarga ports... si se
	// piden sin ports en la misma selección, se omiten con una advertencia,
	// no rompen el run" — spec/05).
	var resultados []scanner.FindingResult
	var puertosSinHTTP []scanner.PuertoAbiertoSinHTTP
	if checkHabilitado(checksSeleccionados, "ports") {
		cfg := scanner.EngineConfig{
			Concurrencia:     deps.activeScanConcurrency(),
			PrefilterTimeout: deps.prefilterTimeout(),
			HTTPProbe:        deps.httpProbeConfig(),
		}
		escanear := deps.Escanear
		if escanear == nil {
			escanear = scanner.Escanear
		}
		resultados, puertosSinHTTP = escanear(ctx, targets, cfg)
	} else {
		var dependientes []string
		for _, c := range []string{"headers", "sri", "tech", "tls", "exposed_paths"} {
			if checkHabilitado(checksSeleccionados, c) {
				dependientes = append(dependientes, c)
			}
		}
		if len(dependientes) > 0 {
			registrar(fmt.Errorf("checks %s piden la respuesta HTTP que descarga \"ports\", no seleccionada esta corrida — se omiten", strings.Join(dependientes, ", ")))
		}
	}

	// Dataset de tecnologías (checks/techfingerprint.go): se carga y compila
	// una sola vez por run, no una vez por Finding (spec/07-H/L).
	var tecnologias, wafChallenges []checks.TechnologyRule
	if checkHabilitado(checksSeleccionados, "tech") && len(resultados) > 0 {
		tecnologias, wafChallenges, err = checks.CargarDatasetTecnologias()
		registrar(err)
	}

	for _, r := range resultados {
		if _, err := deps.Store.CreateFinding(persistCtx, domain.Finding{
			RunID: run.ID, AssetID: r.AssetID, Port: r.Puerto, Protocolo: r.Protocolo,
			URL: r.URL, StatusHTTP: r.StatusHTTP, Titulo: r.Titulo, ServerHeader: r.ServerHeader,
			ContentType: r.ContentType, ResponseTimeMs: r.ResponseTimeMs,
		}); err != nil {
			registrar(fmt.Errorf("escaneo activo: guardando finding: %w", err))
		}

		var signalsFinding []domain.Signal
		if checkHabilitado(checksSeleccionados, "headers") {
			signalsFinding = append(signalsFinding, checks.CheckWebHeaders(r.Headers, r.Protocolo == "https")...)

			if r.StatusHTTP >= 300 && r.StatusHTTP < 400 && r.Headers.Get("Location") != "" {
				if asset, ok := assetPorID[r.AssetID]; ok && asset.IP != nil {
					hostname := ""
					if asset.Hostname != nil {
						hostname = *asset.Hostname
					}
					redirectCtx, cancel := context.WithTimeout(ctx, deps.httpProbeConfig().TotalTimeout)
					signalsFinding = append(signalsFinding, checks.CheckCadenaRedirects(
						redirectCtx, *asset.IP, r.Puerto, hostname, r.Protocolo, r.StatusHTTP, r.Headers, r.URL, deps.httpProbeConfig())...)
					cancel()
				}
			}
		}
		if checkHabilitado(checksSeleccionados, "sri") {
			signalsFinding = append(signalsFinding, checks.CheckSRI(r.Body, r.URL)...)
		}
		if checkHabilitado(checksSeleccionados, "tech") {
			titulo := ""
			if r.Titulo != nil {
				titulo = *r.Titulo
			}
			signalsFinding = append(signalsFinding, checks.CheckTechFingerprint(r.Headers, r.Body, titulo, tecnologias, wafChallenges)...)
			if sig, ok := checks.CheckProxyExpuesto(r.Headers); ok {
				signalsFinding = append(signalsFinding, sig)
			}

			if producto, version, ok := checks.ExtraerVersionCMS(r.Body); ok {
				cveCtx, cancel := context.WithTimeout(ctx, deps.providerTimeout())
				cveDeps := checks.CMSCVEDeps{HTTPClient: deps.HTTPClient, Limiter: deps.Limiter, NVDBaseURL: deps.NVDBaseURL}
				signalsFinding = append(signalsFinding, checks.CheckCMSVersionCVE(cveCtx, cveDeps, producto, version)...)
				cancel()
			}
		}
		if checkHabilitado(checksSeleccionados, "exposed_paths") {
			signalsFinding = append(signalsFinding, checks.CheckListadoDirectorio(r.Body, r.URL)...)
		}
		if checkHabilitado(checksSeleccionados, "tls") && r.Protocolo == "https" {
			certSignals, sans := checks.CheckCertificado(r.TLS, deps.ahora())
			signalsFinding = append(signalsFinding, certSignals...)

			for _, san := range sans {
				sanLower := strings.ToLower(san)
				if hostnamesConocidos[sanLower] {
					continue
				}
				hostnamesConocidos[sanLower] = true
				sanCopia := san
				if _, err := deps.Store.CreateAsset(persistCtx, domain.Asset{
					TargetID: target.ID, Hostname: &sanCopia, Source: domain.AssetSourceTLSSAN, FirstSeenRunID: run.ID,
				}); err != nil {
					registrar(fmt.Errorf("escaneo activo: guardando asset del SAN %s: %w", san, err))
				}
			}

			asset := assetPorID[r.AssetID]
			tlsDeps := checks.TLSActivoDeps{IP: *asset.IP, Puerto: r.Puerto}
			if asset.Hostname != nil {
				tlsDeps.SNI = *asset.Hostname
			}
			checkVersiones := deps.CheckVersionesTLS
			if checkVersiones == nil {
				checkVersiones = checks.CheckVersionesTLS
			}
			checkPFS := deps.CheckPFS
			if checkPFS == nil {
				checkPFS = checks.CheckPFS
			}
			calcularFingerprint := deps.CalcularFingerprintTLS
			if calcularFingerprint == nil {
				calcularFingerprint = checks.CalcularFingerprintTLS
			}
			tlsCtx, cancel := context.WithTimeout(ctx, deps.httpProbeConfig().TotalTimeout)
			signalsFinding = append(signalsFinding, checkVersiones(tlsCtx, tlsDeps)...)
			signalsFinding = append(signalsFinding, checkPFS(tlsCtx, tlsDeps)...)
			fingerprintSignal := calcularFingerprint(tlsCtx, tlsDeps)
			cancel()
			if fingerprintSignal.Title != "" {
				signalsFinding = append(signalsFinding, fingerprintSignal)
			}
		}

		assetID := r.AssetID
		for i := range signalsFinding {
			signalsFinding[i].AssetID = &assetID
		}
		registrar(persistirSignals(persistCtx, deps, run, signalsFinding))
	}

	if len(puertosSinHTTP) > 0 {
		registrar(persistirPuertosExpuestos(persistCtx, deps, run, puertosSinHTTP))
	}

	if checkHabilitado(checksSeleccionados, "subtakeover") {
		registrar(consultarSubtakeoverActivo(ctx, deps, run, assets))
	}
	if checkHabilitado(checksSeleccionados, "storage") {
		registrar(consultarBuckets(ctx, deps, run))
	}
	if checkHabilitado(checksSeleccionados, "exposed_paths") {
		registrar(consultarRutasComunes(ctx, deps, run, resultados, assetPorID))
	}

	return errors.Join(errs...)
}

// persistirPuertosExpuestos convierte cada scanner.PuertoAbiertoSinHTTP en
// una Signal si el puerto es sensible (checks.CheckPuertoExpuesto) —
// spec/07-superficie-de-amenaza.md sección C. A diferencia del resto de las
// Signal de esta fase, no depende de "ports" estar en checksSeleccionados
// por separado: si el pre-filtro corrió (ports habilitado, condición ya
// aplicada por el llamador antes de que puertosSinHTTP pueda tener algo),
// evaluar qué puertos sensibles quedaron expuestos es parte del mismo
// escaneo, no un check aparte que se pueda pedir/omitir solo.
func persistirPuertosExpuestos(ctx context.Context, deps Deps, run domain.Run, puertosSinHTTP []scanner.PuertoAbiertoSinHTTP) error {
	var signals []domain.Signal
	for _, p := range puertosSinHTTP {
		signal, ok := checks.CheckPuertoExpuesto(p.Puerto)
		if !ok {
			continue
		}
		assetID := p.AssetID
		signal.AssetID = &assetID
		signals = append(signals, signal)
	}
	if len(signals) == 0 {
		return nil
	}
	return persistirSignals(ctx, deps, run, signals)
}

// consultarSubtakeoverActivo confirma, con un único GET adicional por
// candidato, los Asset cuyo CNAME matchea un servicio conocido —
// spec/07-superficie-de-amenaza.md sección F ("con autorización, confirma
// con un GET adicional"). Vuelve a resolver el CNAME (ya se resolvió una
// vez en el paso pasivo de checks.go, dentro de consultarSubtakeoverPasivo)
// en vez de threadear el resultado entre los dos pasos — es una sola
// consulta DNS extra, barata, y mantiene este archivo independiente del de
// la Fase 3.
func consultarSubtakeoverActivo(ctx context.Context, deps Deps, run domain.Run, assets []domain.Asset) error {
	cnameResolver, ok := deps.Resolver.(checks.CNAMEResolver)
	if !ok {
		return nil
	}

	var errs []error
	for _, a := range assets {
		if a.Hostname == nil || a.IP == nil {
			continue
		}
		// Mismo guardia SSRF/DNS-rebinding que el escaneo de puertos
		// (spec/05-reglas-de-negocio.md: un Asset que resuelve a una IP no
		// ruteable "no se le corren Finding/checks activos") — a diferencia
		// del pre-filtro de puertos, acá `assets` llega sin filtrar
		// (`ListAssetsByTarget` no aplica ningún filtro), así que hay que
		// revalidar antes de dialear. Bug real encontrado en revisión: esta
		// verificación faltaba y permitía que un Asset con IP privada
		// recibiera igual una request HTTPS real.
		ip := net.ParseIP(*a.IP)
		if ip == nil || recon.EsIPNoRuteable(ip) {
			continue
		}

		lookupCtx, cancel := context.WithTimeout(ctx, deps.dnsTimeout())
		cname, err := cnameResolver.LookupCNAME(lookupCtx, *a.Hostname)
		cancel()
		if err != nil || cname == "" {
			continue
		}
		cname = strings.ToLower(strings.TrimSuffix(cname, "."))

		confirmar := deps.CheckSubtakeoverActivo
		if confirmar == nil {
			confirmar = checks.CheckSubtakeoverActivo
		}
		confirmCtx, cancel := context.WithTimeout(ctx, deps.httpProbeConfig().TotalTimeout)
		signals := confirmar(confirmCtx, a, cname, 443, deps.httpProbeConfig())
		cancel()
		if err := persistirSignals(context.WithoutCancel(ctx), deps, run, signals); err != nil {
			errs = append(errs, fmt.Errorf("subtakeover activo: %w", err))
		}
	}
	return errors.Join(errs...)
}

// consultarBuckets prueba los candidatos de bucket a partir del nombre de
// organización que whois ya trajo en este mismo run —
// spec/07-superficie-de-amenaza.md sección D.
func consultarBuckets(ctx context.Context, deps Deps, run domain.Run) error {
	// A diferencia de nombreOrg=="" (no hay whois, no es un error), un err
	// acá es un fallo real del store — se propaga como advertencia, mismo
	// criterio que consultarThreatIntel con ListIntelByRun (no debe
	// silenciarse un fallo real de lectura).
	nombreOrg, err := nombreOrgDesdeWhois(ctx, deps, run.ID)
	if err != nil {
		return fmt.Errorf("buckets: leyendo whois del run: %w", err)
	}
	if nombreOrg == "" {
		return nil
	}

	expDeps := checks.ExposureDeps{
		HTTPClient: deps.HTTPClient, Limiter: deps.Limiter, Timeout: deps.providerTimeout(),
		S3BaseURLFmt: deps.S3BaseURLFmt, AzureBaseURLFmt: deps.AzureBaseURLFmt, GCSBaseURLFmt: deps.GCSBaseURLFmt,
	}
	bucketCtx, cancel := context.WithTimeout(ctx, deps.providerTimeout())
	signals := checks.CheckBuckets(bucketCtx, expDeps, nombreOrg)
	cancel()

	if err := persistirSignals(context.WithoutCancel(ctx), deps, run, signals); err != nil {
		return fmt.Errorf("buckets: %w", err)
	}
	return nil
}

// nombreOrgDesdeWhois lee el IntelRecord provider=whois de este run (ya
// persistido por consultarWhois en run.go) y devuelve su campo Org.
func nombreOrgDesdeWhois(ctx context.Context, deps Deps, runID int64) (string, error) {
	intel, err := deps.Store.ListIntelByRun(ctx, runID, nil)
	if err != nil {
		return "", err
	}
	for _, rec := range intel {
		if rec.Provider != domain.IntelProviderWhois {
			continue
		}
		var resumen recon.WhoisSummary
		if err := json.Unmarshal(rec.Summary, &resumen); err == nil {
			return resumen.Org, nil
		}
	}
	return "", nil
}

// consultarRutasComunes prueba las rutas de mala configuración de la
// sección E sobre cada Finding ya confirmado (mismo host:puerto, dial
// pinned al Asset.IP ya validado) — spec/07-superficie-de-amenaza.md
// sección E.
func consultarRutasComunes(ctx context.Context, deps Deps, run domain.Run, resultados []scanner.FindingResult, assetPorID map[int64]domain.Asset) error {
	var errs []error
	expDeps := checks.ExposureDeps{Limiter: deps.Limiter, Timeout: deps.providerTimeout()}
	checkRutas := deps.CheckRutasComunes
	if checkRutas == nil {
		checkRutas = checks.CheckRutasComunes
	}
	for _, r := range resultados {
		asset, ok := assetPorID[r.AssetID]
		if !ok || asset.IP == nil {
			continue
		}
		hostname := ""
		if asset.Hostname != nil {
			hostname = *asset.Hostname
		}

		rutasCtx, cancel := context.WithTimeout(ctx, deps.providerTimeout())
		signals := checkRutas(rutasCtx, expDeps, *asset.IP, r.Puerto, hostname, r.Protocolo, deps.httpProbeConfig())
		cancel()
		assetID := r.AssetID
		for i := range signals {
			signals[i].AssetID = &assetID
		}
		if err := persistirSignals(context.WithoutCancel(ctx), deps, run, signals); err != nil {
			errs = append(errs, fmt.Errorf("rutas comunes: %w", err))
		}
	}
	return errors.Join(errs...)
}
