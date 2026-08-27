package report_test

import (
	"strings"
	"testing"
	"time"

	"tjscan/internal/domain"
	"tjscan/internal/report"
	"tjscan/internal/store"
)

func detalleDePrueba() store.RunDetail {
	inicio := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	fin := inicio.Add(12 * time.Second)
	return store.RunDetail{
		Target: domain.Target{ID: 7, Value: "example.com", Type: domain.TargetTypeDomain},
		Run: domain.Run{
			ID: 42, TargetID: 7, StartedAt: inicio, FinishedAt: &fin,
			Status: domain.RunStatusCompleted,
		},
	}
}

func TestBuildLines_PrimeraLineaEsUnBannerConElEstadoDelRun(t *testing.T) {
	detail := detalleDePrueba()

	lineas := report.BuildLines(detail)

	if len(lineas) == 0 {
		t.Fatal("se esperaba al menos una línea")
	}
	if lineas[0].Kind != report.LineKindBanner {
		t.Errorf("lineas[0].Kind = %q, se esperaba %q", lineas[0].Kind, report.LineKindBanner)
	}
	if !strings.Contains(lineas[0].Text(), "completed") {
		t.Errorf("primera línea = %q, se esperaba que mencionara el status", lineas[0].Text())
	}
}

func TestBuildLines_UltimaLineaEsElCierreConIconoDeExito(t *testing.T) {
	detail := detalleDePrueba()

	lineas := report.BuildLines(detail)

	ultima := lineas[len(lineas)-1]
	if ultima.Kind != report.LineKindDone {
		t.Fatalf("última línea Kind = %q, se esperaba %q", ultima.Kind, report.LineKindDone)
	}
	if ultima.Icon != "✅" {
		t.Errorf("Icon = %q, se esperaba ✅ (run completed sin error)", ultima.Icon)
	}
}

func TestBuildLines_CierreConAdvertenciaUsaIconoDeAdvertencia(t *testing.T) {
	detail := detalleDePrueba()
	err := "whois: timeout"
	detail.Run.Error = &err

	lineas := report.BuildLines(detail)

	ultima := lineas[len(lineas)-1]
	if ultima.Icon != "⚠️" {
		t.Errorf("Icon = %q, se esperaba ⚠️ (run completed con error no nil)", ultima.Icon)
	}
	// La advertencia también aparece como su propia línea, antes del cierre.
	var encontrada bool
	for _, l := range lineas {
		if l.Kind == report.LineKindWarning && strings.Contains(l.Label, "whois: timeout") {
			encontrada = true
		}
	}
	if !encontrada {
		t.Error("se esperaba una línea LineKindWarning con el texto de run.Error")
	}
}

func TestBuildLines_IntelYSignalDeNivelTargetAparecenAntesQueLosAssets(t *testing.T) {
	detail := detalleDePrueba()
	detail.IntelDelTarget = []domain.IntelRecord{
		{Provider: domain.IntelProviderWhois, Summary: []byte(`{"registrar":"Ejemplo"}`)},
	}
	detail.SignalsDelTarget = []domain.Signal{
		{Category: domain.SignalCategoryEmail, Severity: domain.SeverityHigh, Title: "DMARC ausente"},
	}
	hostname := "app.example.com"
	detail.Assets = []store.AssetDetail{
		{Asset: domain.Asset{ID: 1, Hostname: &hostname, Source: domain.AssetSourceDNS}},
	}

	lineas := report.BuildLines(detail)

	var idxIntel, idxSignal, idxAsset int = -1, -1, -1
	for i, l := range lineas {
		switch {
		case l.Kind == report.LineKindIntel && idxIntel == -1:
			idxIntel = i
		case l.Kind == report.LineKindSignal && idxSignal == -1:
			idxSignal = i
		case l.Kind == report.LineKindAsset && idxAsset == -1:
			idxAsset = i
		}
	}
	if idxIntel == -1 || idxSignal == -1 || idxAsset == -1 {
		t.Fatalf("faltó alguna línea: intel=%d signal=%d asset=%d", idxIntel, idxSignal, idxAsset)
	}
	if !(idxIntel < idxAsset && idxSignal < idxAsset) {
		t.Errorf("se esperaba intel/signal de Target antes que los assets: idxIntel=%d idxSignal=%d idxAsset=%d",
			idxIntel, idxSignal, idxAsset)
	}
}

func TestBuildLines_AssetConFindingIntelYSignalGeneraUnaLineaDeCadaUno(t *testing.T) {
	detail := detalleDePrueba()
	hostname := "app.example.com"
	ip := "203.0.113.10"
	titulo := "Ejemplo"
	asset := domain.Asset{ID: 1, Hostname: &hostname, IP: &ip, Source: domain.AssetSourceDNS}
	detail.Assets = []store.AssetDetail{{
		Asset: asset,
		Findings: []domain.Finding{
			{Port: 443, Protocolo: "https", URL: "https://app.example.com:443/", StatusHTTP: 200, Titulo: &titulo},
		},
		Intel: []domain.IntelRecord{
			{Provider: domain.IntelProviderShodan, Summary: []byte(`{"org":"Ejemplo"}`)},
		},
		Signals: []domain.Signal{
			{Category: domain.SignalCategoryHeaders, Severity: domain.SeverityMedium, Title: "CSP ausente"},
		},
	}}

	lineas := report.BuildLines(detail)

	var tieneAsset, tieneFinding, tieneIntel, tieneSignal bool
	for _, l := range lineas {
		switch l.Kind {
		case report.LineKindAsset:
			tieneAsset = strings.Contains(l.Label, "app.example.com")
		case report.LineKindFinding:
			tieneFinding = strings.Contains(l.Label, "443") && strings.Contains(l.Label, "Ejemplo")
		case report.LineKindIntel:
			tieneIntel = strings.Contains(l.Label, "shodan")
		case report.LineKindSignal:
			tieneSignal = strings.Contains(l.Label, "CSP ausente")
		}
	}
	if !tieneAsset || !tieneFinding || !tieneIntel || !tieneSignal {
		t.Errorf("faltó alguna línea: asset=%v finding=%v intel=%v signal=%v", tieneAsset, tieneFinding, tieneIntel, tieneSignal)
	}
}

func TestLine_TextAntepneElIconoAlLabel(t *testing.T) {
	l := report.Line{Icon: "🔴", Label: "algo"}
	if got := l.Text(); got != "🔴 algo" {
		t.Errorf("Text() = %q, se esperaba %q", got, "🔴 algo")
	}
}

func TestLine_TextSinIconoDevuelveSoloElLabel(t *testing.T) {
	l := report.Line{Label: "algo"}
	if got := l.Text(); got != "algo" {
		t.Errorf("Text() = %q, se esperaba %q", got, "algo")
	}
}

func TestBuildLines_SenalDeStorageConBlobsGeneraLineasFormateadas(t *testing.T) {
	detail := detalleDePrueba()
	
	detail.SignalsDelTarget = []domain.Signal{
		{
			Category: domain.SignalCategoryStorage,
			Severity: domain.SeverityHigh,
			Title:    "Bucket DigitalOcean público: digitallearning",
			Detail: []byte(`{
				"proveedor": "dos",
				"bucket": "digitallearning",
				"url": "https://digitallearning.nyc3.digitaloceanspaces.com/",
				"bucket_host": "digitallearning.nyc3.digitaloceanspaces.com",
				"blobs": [
					{
						"path": "bupa/certificados_automaticos/1.pdf",
						"last_modified": "2022-01-27",
						"size_human": "107 KB"
					}
				]
			}`),
		},
	}

	lineas := report.BuildLines(detail)

	var idxPath, idxFile, idxMeta int = -1, -1, -1
	for i, l := range lineas {
		if l.Label == "bupa/certificados_automaticos/1.pdf" {
			idxPath = i
		} else if l.Label == "File - 2022-01-27" {
			idxFile = i
		} else if strings.Contains(l.Label, "Type: Dos | Size: 107 KB | Bucket: digitallearning.nyc3.digitaloceanspaces.com") {
			idxMeta = i
		}
	}

	if idxPath == -1 || idxFile == -1 || idxMeta == -1 {
		t.Fatalf("no se encontraron las lineas del blob expandido: idxPath=%d, idxFile=%d, idxMeta=%d", idxPath, idxFile, idxMeta)
	}

	if idxFile != idxPath+1 || idxMeta != idxFile+1 {
		t.Errorf("las lineas del blob no aparecen consecutivas o en el orden correcto")
	}

	if lineas[idxPath].Icon != "" || lineas[idxFile].Icon != "" || lineas[idxMeta].Icon != "" {
		t.Errorf("las lineas del blob no deben tener icono")
	}

	if lineas[idxPath].Text() != "bupa/certificados_automaticos/1.pdf" {
		t.Errorf("formato incorrecto en la línea de path: %q", lineas[idxPath].Text())
	}
	if lineas[idxFile].Text() != "File - 2022-01-27" {
		t.Errorf("formato incorrecto en la línea de fecha: %q", lineas[idxFile].Text())
	}
	if lineas[idxMeta].Text() != "Type: Dos | Size: 107 KB | Bucket: digitallearning.nyc3.digitaloceanspaces.com" {
		t.Errorf("formato incorrecto en la línea de metadatos: %q", lineas[idxMeta].Text())
	}
}

func TestBuildLines_SenalConDetalleGeneralSeFormateaCorrectamente(t *testing.T) {
	detail := detalleDePrueba()

	detail.SignalsDelTarget = []domain.Signal{
		{
			Category: domain.SignalCategoryHeaders,
			Severity: domain.SeverityMedium,
			Title:    "Cabeceras de seguridad ausentes",
			Detail:   []byte(`{"missing": ["Strict-Transport-Security", "Content-Security-Policy"]}`),
		},
	}

	lineas := report.BuildLines(detail)

	var encontrada bool
	for _, l := range lineas {
		if strings.Contains(l.Label, "missing:") && strings.Contains(l.Label, "Strict-Transport-Security") {
			encontrada = true
			if l.Icon != "" {
				t.Errorf("las lineas de detalle no deben tener icono")
			}
		}
	}

	if !encontrada {
		t.Errorf("esperaba encontrar los detalles de la señal formateados en las líneas del reporte, signals=%+v", lineas)
	}
}

func TestFormatearIntelSummary(t *testing.T) {
	// 1. Shodan con vulnerabilidades
	gotShodanVuln := report.FormatearIntelSummary("shodan", []byte(`{"vulns":["CVE-2023-1234","CVE-2023-5678"]}`))
	if gotShodanVuln != "Vulnerabilidades: CVE-2023-1234 (+1)" {
		t.Errorf("formateo shodan vuln = %q", gotShodanVuln)
	}

	// 2. Shodan con puertos
	gotShodanPorts := report.FormatearIntelSummary("shodan", []byte(`{"ports":[80,443]}`))
	if gotShodanPorts != "puertos conocidos: 80, 443" {
		t.Errorf("formateo shodan ports = %q", gotShodanPorts)
	}

	// 3. Shodan sin datos
	gotShodanVacio := report.FormatearIntelSummary("shodan", []byte(`{}`))
	if gotShodanVacio != "sin datos indexados" {
		t.Errorf("formateo shodan vacio = %q", gotShodanVacio)
	}

	// 4. VirusTotal limpio
	gotVTLimpio := report.FormatearIntelSummary("virustotal", []byte(`{"malicious_votes":0}`))
	if gotVTLimpio != "sin votos maliciosos" {
		t.Errorf("formateo virustotal limpio = %q", gotVTLimpio)
	}
}

func TestObtenerEstadoConectores(t *testing.T) {
	detail := detalleDePrueba()
	// shodan consultado pero sin datos
	detail.Run.ProvidersQueried = []string{"shodan", "virustotal"}
	detail.IntelDelTarget = []domain.IntelRecord{
		{
			Provider: "shodan",
			Summary:  []byte(`{}`), // sin datos
		},
	}
	// virustotal con error registrado
	msgErr := "virustotal: error de API 403"
	detail.Run.Error = &msgErr

	estados := report.ObtenerEstadoConectores(detail)

	// Validamos que se generen los estados deducidos correctamente
	var vioShodanActivo, vioVTError, vioAbuseNoConfig bool
	for _, l := range estados {
		if strings.Contains(l, "shodan: ACTIVO (sin datos indexados") {
			vioShodanActivo = true
		} else if strings.Contains(l, "virustotal: ERROR") {
			vioVTError = true
		} else if strings.Contains(l, "abuseipdb: NO CONFIGURADO") {
			vioAbuseNoConfig = true
		}
	}

	if !vioShodanActivo {
		t.Errorf("esperaba estado shodan activo sin datos indexados, got=%+v", estados)
	}
	if !vioVTError {
		t.Errorf("esperaba estado virustotal error, got=%+v", estados)
	}
	if !vioAbuseNoConfig {
		t.Errorf("esperaba estado abuseipdb no configurado, got=%+v", estados)
	}
}
