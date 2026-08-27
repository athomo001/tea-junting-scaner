package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"tjscan/internal/domain"
	"tjscan/internal/store"
)

// crearRunDePrueba crea un Run adicional sobre el mismo target — a
// diferencia de crearTargetYRunDePrueba (store_test.go), recibe el target ya
// creado, porque los tests de diff necesitan varios Run del mismo Target.
func crearRunDePrueba(t *testing.T, s *store.Store, targetID int64, checksSelected []string) domain.Run {
	t.Helper()
	run, err := s.CreateRun(context.Background(), domain.Run{
		TargetID:       targetID,
		StartedAt:      time.Now().UTC(),
		Status:         domain.RunStatusCompleted,
		CacheMode:      domain.CacheModeEnabled,
		ChecksSelected: checksSelected,
	})
	if err != nil {
		t.Fatalf("CreateRun: %v", err)
	}
	return run
}

func TestDiff_RunInexistenteDevuelveErrRunNotFound(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	target, _ := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	run := crearRunDePrueba(t, s, target.ID, []string{"all"})

	if _, err := s.Diff(ctx, run.ID, 9999); !errors.Is(err, store.ErrRunNotFound) {
		t.Errorf("err = %v, se esperaba ErrRunNotFound", err)
	}
	if _, err := s.Diff(ctx, 9999, run.ID); !errors.Is(err, store.ErrRunNotFound) {
		t.Errorf("err = %v, se esperaba ErrRunNotFound", err)
	}
}

func TestDiff_RunsDeTargetsDistintosDevuelveErrDiffTargetMismatch(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	targetA, _ := s.CreateOrGetTarget(ctx, "a.example.com", domain.TargetTypeDomain)
	targetB, _ := s.CreateOrGetTarget(ctx, "b.example.com", domain.TargetTypeDomain)
	runA := crearRunDePrueba(t, s, targetA.ID, []string{"all"})
	runB := crearRunDePrueba(t, s, targetB.ID, []string{"all"})

	if _, err := s.Diff(ctx, runA.ID, runB.ID); !errors.Is(err, store.ErrDiffTargetMismatch) {
		t.Errorf("err = %v, se esperaba ErrDiffTargetMismatch", err)
	}
}

func TestDiff_FromPosteriorATooIgualDevuelveErrDiffInvalidOrder(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	target, _ := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	run1 := crearRunDePrueba(t, s, target.ID, []string{"all"})
	run2 := crearRunDePrueba(t, s, target.ID, []string{"all"})

	if _, err := s.Diff(ctx, run2.ID, run1.ID); !errors.Is(err, store.ErrDiffInvalidOrder) {
		t.Errorf("err = %v, se esperaba ErrDiffInvalidOrder (orden invertido)", err)
	}
	if _, err := s.Diff(ctx, run1.ID, run1.ID); !errors.Is(err, store.ErrDiffInvalidOrder) {
		t.Errorf("err = %v, se esperaba ErrDiffInvalidOrder (from == to)", err)
	}
}

func TestDiff_AssetDescubiertoDespuesDeFromApareceComoNuevo(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	target, _ := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	run1 := crearRunDePrueba(t, s, target.ID, []string{"all"})
	run2 := crearRunDePrueba(t, s, target.ID, []string{"all"})

	hostnameViejo := "old.example.com"
	if _, err := s.CreateAsset(ctx, domain.Asset{TargetID: target.ID, Hostname: &hostnameViejo, Source: domain.AssetSourceDNS, FirstSeenRunID: run1.ID}); err != nil {
		t.Fatalf("CreateAsset (viejo): %v", err)
	}
	hostnameNuevo := "new.example.com"
	if _, err := s.CreateAsset(ctx, domain.Asset{TargetID: target.ID, Hostname: &hostnameNuevo, Source: domain.AssetSourceCrtSH, FirstSeenRunID: run2.ID}); err != nil {
		t.Fatalf("CreateAsset (nuevo): %v", err)
	}

	diff, err := s.Diff(ctx, run1.ID, run2.ID)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if len(diff.AssetsNuevos) != 1 || diff.AssetsNuevos[0].Hostname == nil || *diff.AssetsNuevos[0].Hostname != hostnameNuevo {
		t.Errorf("AssetsNuevos = %+v, se esperaba solo %q", diff.AssetsNuevos, hostnameNuevo)
	}
	if len(diff.AssetsDesaparecidos) != 0 {
		t.Errorf("AssetsDesaparecidos = %+v, se esperaba vacío", diff.AssetsDesaparecidos)
	}
}

func TestDiff_AssetConFindingEnFromYNadaEnToApareceComoDesaparecido(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	target, _ := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	run1 := crearRunDePrueba(t, s, target.ID, []string{"all"})
	run2 := crearRunDePrueba(t, s, target.ID, []string{"all"})

	asset, err := s.CreateAsset(ctx, domain.Asset{TargetID: target.ID, Source: domain.AssetSourceDNS, FirstSeenRunID: run1.ID})
	if err != nil {
		t.Fatalf("CreateAsset: %v", err)
	}
	if _, err := s.CreateFinding(ctx, domain.Finding{RunID: run1.ID, AssetID: asset.ID, Port: 80, Protocolo: "http", URL: "http://x/", StatusHTTP: 200}); err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}
	// run2 no reporta nada sobre este asset (ni Finding ni IntelRecord).

	diff, err := s.Diff(ctx, run1.ID, run2.ID)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if len(diff.AssetsDesaparecidos) != 1 || diff.AssetsDesaparecidos[0].ID != asset.ID {
		t.Errorf("AssetsDesaparecidos = %+v, se esperaba solo el asset %d", diff.AssetsDesaparecidos, asset.ID)
	}
}

func TestDiff_AssetSinNadaEnFromNiEnToNoApareceComoDesaparecido(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	target, _ := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	run1 := crearRunDePrueba(t, s, target.ID, []string{"all"})
	run2 := crearRunDePrueba(t, s, target.ID, []string{"all"})

	// Asset conocido desde antes de run1, pero sin Finding/IntelRecord en
	// ninguno de los dos runs comparados — no debería contar como
	// "desaparecido" (nunca estuvo "presente" en from tampoco).
	if _, err := s.CreateAsset(ctx, domain.Asset{TargetID: target.ID, Source: domain.AssetSourceDNS, FirstSeenRunID: run1.ID}); err != nil {
		t.Fatalf("CreateAsset: %v", err)
	}

	diff, err := s.Diff(ctx, run1.ID, run2.ID)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if len(diff.AssetsDesaparecidos) != 0 {
		t.Errorf("AssetsDesaparecidos = %+v, se esperaba vacío", diff.AssetsDesaparecidos)
	}
}

func TestDiff_FindingsSeEmparejanPorAssetYPuerto(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	target, _ := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	run1 := crearRunDePrueba(t, s, target.ID, []string{"all"})
	run2 := crearRunDePrueba(t, s, target.ID, []string{"all"})
	asset, err := s.CreateAsset(ctx, domain.Asset{TargetID: target.ID, Source: domain.AssetSourceDNS, FirstSeenRunID: run1.ID})
	if err != nil {
		t.Fatalf("CreateAsset: %v", err)
	}

	// Puerto 80 en ambos runs -> ni nuevo ni cerrado.
	if _, err := s.CreateFinding(ctx, domain.Finding{RunID: run1.ID, AssetID: asset.ID, Port: 80, Protocolo: "http", URL: "http://x/", StatusHTTP: 200}); err != nil {
		t.Fatalf("CreateFinding 80/run1: %v", err)
	}
	if _, err := s.CreateFinding(ctx, domain.Finding{RunID: run2.ID, AssetID: asset.ID, Port: 80, Protocolo: "http", URL: "http://x/", StatusHTTP: 200}); err != nil {
		t.Fatalf("CreateFinding 80/run2: %v", err)
	}
	// Puerto 22 solo en run1 -> cerrado.
	if _, err := s.CreateFinding(ctx, domain.Finding{RunID: run1.ID, AssetID: asset.ID, Port: 22, Protocolo: "tcp", URL: "tcp://x:22", StatusHTTP: 0}); err != nil {
		t.Fatalf("CreateFinding 22/run1: %v", err)
	}
	// Puerto 443 solo en run2 -> nuevo.
	if _, err := s.CreateFinding(ctx, domain.Finding{RunID: run2.ID, AssetID: asset.ID, Port: 443, Protocolo: "https", URL: "https://x/", StatusHTTP: 200}); err != nil {
		t.Fatalf("CreateFinding 443/run2: %v", err)
	}

	diff, err := s.Diff(ctx, run1.ID, run2.ID)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if len(diff.PuertosNuevos) != 1 || diff.PuertosNuevos[0].Port != 443 {
		t.Errorf("PuertosNuevos = %+v, se esperaba solo el puerto 443", diff.PuertosNuevos)
	}
	if len(diff.PuertosCerrados) != 1 || diff.PuertosCerrados[0].Port != 22 {
		t.Errorf("PuertosCerrados = %+v, se esperaba solo el puerto 22", diff.PuertosCerrados)
	}
}

func TestDiff_IntelCambiadaReportaCampoPorCampoSoloLoQueDifiere(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	target, _ := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	run1 := crearRunDePrueba(t, s, target.ID, []string{"all"})
	run2 := crearRunDePrueba(t, s, target.ID, []string{"all"})

	if _, err := s.SaveIntelRecord(ctx, domain.IntelRecord{
		RunID: run1.ID, AssetID: nil, Provider: domain.IntelProviderWhois,
		Summary: []byte(`{"registrar":"GoDaddy.com, LLC","org":"Ejemplo Corp"}`),
		Raw:     []byte(`{}`), QueriedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SaveIntelRecord run1: %v", err)
	}
	// registrar cambió (posible secuestro de dominio); org se mantiene igual
	// (aunque con distinto formato de espacios, no debería reportarse).
	if _, err := s.SaveIntelRecord(ctx, domain.IntelRecord{
		RunID: run2.ID, AssetID: nil, Provider: domain.IntelProviderWhois,
		Summary: []byte(`{"registrar": "Evil Registrar Inc", "org":"Ejemplo Corp"}`),
		Raw:     []byte(`{}`), QueriedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SaveIntelRecord run2: %v", err)
	}

	diff, err := s.Diff(ctx, run1.ID, run2.ID)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if len(diff.IntelCambiada) != 1 {
		t.Fatalf("IntelCambiada = %+v, se esperaba 1 entrada (solo registrar)", diff.IntelCambiada)
	}
	cambio := diff.IntelCambiada[0]
	if cambio.Campo != "registrar" || cambio.AssetID != nil {
		t.Errorf("cambio = %+v, se esperaba campo=registrar, asset_id=nil", cambio)
	}
	if string(cambio.Antes) != `"GoDaddy.com, LLC"` || string(cambio.Despues) != `"Evil Registrar Inc"` {
		t.Errorf("antes/despues = %s / %s, no coincide", cambio.Antes, cambio.Despues)
	}
}

func TestDiff_IntelNuevaEnToSinRegistroPrevioEnFromSeReportaComoCambio(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	target, _ := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	run1 := crearRunDePrueba(t, s, target.ID, []string{"all"})
	run2 := crearRunDePrueba(t, s, target.ID, []string{"all"})
	asset, err := s.CreateAsset(ctx, domain.Asset{TargetID: target.ID, Source: domain.AssetSourceDNS, FirstSeenRunID: run1.ID})
	if err != nil {
		t.Fatalf("CreateAsset: %v", err)
	}

	// shodan no se consultó en run1 (sin key en esa corrida), sí en run2.
	if _, err := s.SaveIntelRecord(ctx, domain.IntelRecord{
		RunID: run2.ID, AssetID: &asset.ID, Provider: domain.IntelProviderShodan,
		Summary: []byte(`{"vulns":["CVE-2024-1234"]}`), Raw: []byte(`{}`), QueriedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SaveIntelRecord: %v", err)
	}

	diff, err := s.Diff(ctx, run1.ID, run2.ID)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if len(diff.IntelCambiada) != 1 || diff.IntelCambiada[0].Campo != "vulns" {
		t.Fatalf("IntelCambiada = %+v, se esperaba 1 entrada de vulns", diff.IntelCambiada)
	}
	if diff.IntelCambiada[0].Antes != nil {
		t.Errorf("Antes = %s, se esperaba nil (shodan no existía en run1)", diff.IntelCambiada[0].Antes)
	}
}

func TestDiff_SignalsNuevaYResuelta(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	target, _ := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	run1 := crearRunDePrueba(t, s, target.ID, []string{"all"})
	run2 := crearRunDePrueba(t, s, target.ID, []string{"all"})

	// Presente en from, ausente en to -> resuelta (buena noticia, ej. se
	// agregó el header que faltaba).
	if _, err := s.CreateSignal(ctx, domain.Signal{RunID: run1.ID, Category: domain.SignalCategoryEmail, Severity: domain.SeverityHigh, Title: "DMARC ausente", Detail: []byte(`{}`), Passive: true}); err != nil {
		t.Fatalf("CreateSignal (resuelta): %v", err)
	}
	// Presente en to, ausente en from -> nueva.
	if _, err := s.CreateSignal(ctx, domain.Signal{RunID: run2.ID, Category: domain.SignalCategoryStorage, Severity: domain.SeverityHigh, Title: "Bucket S3 público: ejemplo-backup", Detail: []byte(`{}`), Passive: false}); err != nil {
		t.Fatalf("CreateSignal (nueva): %v", err)
	}

	diff, err := s.Diff(ctx, run1.ID, run2.ID)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if len(diff.SignalsNuevas) != 1 || diff.SignalsNuevas[0].Title != "Bucket S3 público: ejemplo-backup" {
		t.Errorf("SignalsNuevas = %+v, no coincide", diff.SignalsNuevas)
	}
	if len(diff.SignalsResueltas) != 1 || diff.SignalsResueltas[0].Title != "DMARC ausente" {
		t.Errorf("SignalsResueltas = %+v, no coincide", diff.SignalsResueltas)
	}
}

func TestDiff_CategoriaNoSeleccionadaEnUnaCorridaQuedaExcluidaYListadaAparte(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	target, _ := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	// run1 corrió "dorking"; run2 restringió --checks a solo "email" (sin
	// dorking) -> dorking no es comparable entre ambas.
	run1 := crearRunDePrueba(t, s, target.ID, []string{"dorking", "email"})
	run2 := crearRunDePrueba(t, s, target.ID, []string{"email"})

	if _, err := s.CreateSignal(ctx, domain.Signal{RunID: run1.ID, Category: domain.SignalCategoryDorking, Severity: domain.SeverityLow, Title: "Archivo .env indexado", Detail: []byte(`{}`), Passive: true}); err != nil {
		t.Fatalf("CreateSignal dorking: %v", err)
	}
	if _, err := s.CreateSignal(ctx, domain.Signal{RunID: run1.ID, Category: domain.SignalCategoryEmail, Severity: domain.SeverityHigh, Title: "DMARC ausente", Detail: []byte(`{}`), Passive: true}); err != nil {
		t.Fatalf("CreateSignal email run1: %v", err)
	}

	diff, err := s.Diff(ctx, run1.ID, run2.ID)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	// Sin la exclusión, "Archivo .env indexado" se reportaría como
	// "resuelta" (falso positivo) porque run2 nunca lo buscó.
	for _, sg := range diff.SignalsResueltas {
		if sg.Category == domain.SignalCategoryDorking {
			t.Errorf("dorking no debería aparecer en SignalsResueltas, no es comparable entre estas corridas")
		}
	}
	if len(diff.SignalsResueltas) != 1 || diff.SignalsResueltas[0].Category != domain.SignalCategoryEmail {
		t.Errorf("SignalsResueltas = %+v, se esperaba solo la de email", diff.SignalsResueltas)
	}
	if len(diff.CategoriasNoComparables) != 1 || diff.CategoriasNoComparables[0] != "dorking" {
		t.Errorf("CategoriasNoComparables = %v, se esperaba [dorking]", diff.CategoriasNoComparables)
	}
}

func TestDiff_CategoriaBreachNuncaQuedaExcluidaPorChecksSelected(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	target, _ := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	// checks_selected nunca incluye "breach" (la generan providers, no
	// checks/) — si se le aplicara la misma regla de comparabilidad, breach
	// quedaría "no comparable" en toda corrida sin excepción.
	run1 := crearRunDePrueba(t, s, target.ID, []string{"email"})
	run2 := crearRunDePrueba(t, s, target.ID, []string{"email"})

	if _, err := s.CreateSignal(ctx, domain.Signal{RunID: run1.ID, Category: domain.SignalCategoryBreach, Severity: domain.SeverityHigh, Title: "3 de 14 emails con brechas conocidas (HIBP)", Detail: []byte(`{}`), Passive: true}); err != nil {
		t.Fatalf("CreateSignal breach: %v", err)
	}

	diff, err := s.Diff(ctx, run1.ID, run2.ID)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if len(diff.SignalsResueltas) != 1 || diff.SignalsResueltas[0].Category != domain.SignalCategoryBreach {
		t.Errorf("SignalsResueltas = %+v, se esperaba la señal de breach (comparada, no excluida)", diff.SignalsResueltas)
	}
	for _, c := range diff.CategoriasNoComparables {
		if c == "breach" {
			t.Errorf("CategoriasNoComparables = %v, breach no debería listarse ahí", diff.CategoriasNoComparables)
		}
	}
}

func TestDiff_AssetsIndexaTodosLosAssetDelTargetPorID(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	target, _ := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	run1 := crearRunDePrueba(t, s, target.ID, []string{"all"})
	run2 := crearRunDePrueba(t, s, target.ID, []string{"all"})
	asset, err := s.CreateAsset(ctx, domain.Asset{TargetID: target.ID, Source: domain.AssetSourceDNS, FirstSeenRunID: run1.ID})
	if err != nil {
		t.Fatalf("CreateAsset: %v", err)
	}

	diff, err := s.Diff(ctx, run1.ID, run2.ID)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if got, ok := diff.Assets[asset.ID]; !ok || got.ID != asset.ID {
		t.Errorf("Assets[%d] = %+v, ok=%v — se esperaba encontrar el asset creado", asset.ID, got, ok)
	}
}

// TestDiff_IntelCambiadaOrdenDeterministaConMismoProviderYCampoEnVariosAssets
// reproduce el hallazgo real de la revisión de estándares: cuando el mismo
// campo del mismo provider cambia para más de un Asset en la misma corrida
// (ej. Shodan agregó el mismo CVE nuevo en dos IPs), el orden de
// IntelCambiada dependía del orden de iteración de un map[intelKey]bool en
// diffIntel — no determinista entre llamadas. Se corre varias veces para que
// una regresión futura (volver a ordenar solo por Provider+Campo) tenga
// buena probabilidad de hacer fallar el test en vez de pasar por casualidad.
func TestDiff_IntelCambiadaOrdenDeterministaConMismoProviderYCampoEnVariosAssets(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	target, _ := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	run1 := crearRunDePrueba(t, s, target.ID, []string{"all"})
	run2 := crearRunDePrueba(t, s, target.ID, []string{"all"})

	assetA, err := s.CreateAsset(ctx, domain.Asset{TargetID: target.ID, Source: domain.AssetSourceDNS, FirstSeenRunID: run1.ID})
	if err != nil {
		t.Fatalf("CreateAsset A: %v", err)
	}
	assetB, err := s.CreateAsset(ctx, domain.Asset{TargetID: target.ID, Source: domain.AssetSourceDNS, FirstSeenRunID: run1.ID})
	if err != nil {
		t.Fatalf("CreateAsset B: %v", err)
	}
	// Aseguramos assetA.ID < assetB.ID (orden de creación en SQLite
	// autoincrement) para poder afirmar el orden esperado del resultado.
	if assetA.ID >= assetB.ID {
		t.Fatalf("se esperaba assetA.ID (%d) < assetB.ID (%d)", assetA.ID, assetB.ID)
	}

	for _, a := range []domain.Asset{assetA, assetB} {
		if _, err := s.SaveIntelRecord(ctx, domain.IntelRecord{RunID: run1.ID, AssetID: &a.ID, Provider: domain.IntelProviderShodan, Summary: []byte(`{"vulns":[]}`), Raw: []byte(`{}`), QueriedAt: time.Now().UTC()}); err != nil {
			t.Fatalf("SaveIntelRecord run1 asset %d: %v", a.ID, err)
		}
		if _, err := s.SaveIntelRecord(ctx, domain.IntelRecord{RunID: run2.ID, AssetID: &a.ID, Provider: domain.IntelProviderShodan, Summary: []byte(`{"vulns":["CVE-2024-1234"]}`), Raw: []byte(`{}`), QueriedAt: time.Now().UTC()}); err != nil {
			t.Fatalf("SaveIntelRecord run2 asset %d: %v", a.ID, err)
		}
	}

	for i := 0; i < 20; i++ {
		diff, err := s.Diff(ctx, run1.ID, run2.ID)
		if err != nil {
			t.Fatalf("Diff (iteración %d): %v", i, err)
		}
		if len(diff.IntelCambiada) != 2 {
			t.Fatalf("IntelCambiada = %+v, se esperaban 2 entradas (una por asset)", diff.IntelCambiada)
		}
		if diff.IntelCambiada[0].AssetID == nil || *diff.IntelCambiada[0].AssetID != assetA.ID ||
			diff.IntelCambiada[1].AssetID == nil || *diff.IntelCambiada[1].AssetID != assetB.ID {
			t.Fatalf("iteración %d: orden = [asset %v, asset %v], se esperaba [asset %d, asset %d] siempre",
				i, diff.IntelCambiada[0].AssetID, diff.IntelCambiada[1].AssetID, assetA.ID, assetB.ID)
		}
	}
}
