package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"

	"tjscan/internal/domain"
)

// Errores de Diff — spec/05-reglas-de-negocio.md ("Comparación (diff) entre
// dos Run del mismo Target") no define códigos explícitos para estos casos
// (solo cubre la lógica de comparación en sí), así que se sigue el mismo
// criterio que el resto del catálogo de errores de runner/ (sentinel + %w,
// mapeado a un código HTTP propio en api/handlers_diff.go).
var (
	ErrRunNotFound        = errors.New("run no encontrado")
	ErrTargetNotFound     = errors.New("target no encontrado")
	ErrDiffTargetMismatch = errors.New("los runs a comparar no pertenecen al mismo target")
	ErrDiffInvalidOrder   = errors.New("from debe ser una corrida anterior a to del mismo target")
)

// IntelChange es una entrada de "intel_cambiada" (spec/03-modelo-de-datos.md,
// "Formato de diff"): un campo del summary de un provider (o de whois, que
// reusa la misma tabla) que cambió de valor entre from y to, sobre un Asset
// puntual o a nivel Target si AssetID es nil.
type IntelChange struct {
	AssetID  *int64
	Provider domain.IntelProvider
	Campo    string
	Antes    json.RawMessage
	Despues  json.RawMessage
}

// DiffResult es la comparación entre dos Run del mismo Target —
// spec/03-modelo-de-datos.md ("Formato de diff").
type DiffResult struct {
	FromRunID int64
	ToRunID   int64

	AssetsNuevos        []domain.Asset
	AssetsDesaparecidos []domain.Asset
	PuertosNuevos       []domain.Finding
	PuertosCerrados     []domain.Finding
	IntelCambiada       []IntelChange
	SignalsNuevas       []domain.Signal
	SignalsResueltas    []domain.Signal

	// CategoriasNoComparables: categorías de Signal excluidas de
	// SignalsNuevas/SignalsResueltas porque checks_selected no coincide
	// entre from y to — spec/05: "evita falsos 'resuelto' cuando en
	// realidad esa corrida nunca buscó esa categoría". "breach" nunca
	// entra acá: la generan providers (runner/providers.go), no checks/,
	// así que no vive en checks_selected — se compara siempre.
	CategoriasNoComparables []string

	// Assets: todos los Asset del Target, indexados por ID — para que
	// cli/diff.go y api/handlers_diff.go puedan resolver hostname/IP de los
	// AssetID referenciados en PuertosNuevos/IntelCambiada/Signals sin otra
	// consulta.
	Assets map[int64]domain.Asset
}

// getRunOrErr envuelve GetRun para distinguir "no encontrado" (sql.ErrNoRows,
// vía el %w que GetRun ya aplica) del resto de errores — Diff lo usa para
// devolver ErrRunNotFound en vez del error genérico de GetRun.
func (s *Store) getRunOrErr(ctx context.Context, id int64) (domain.Run, error) {
	run, err := s.GetRun(ctx, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.Run{}, fmt.Errorf("%w: run %d", ErrRunNotFound, id)
		}
		return domain.Run{}, err
	}
	return run, nil
}

// Diff compara dos Run del mismo Target, spec/05-reglas-de-negocio.md
// ("Comparación (diff) entre dos Run del mismo Target"): fromID debe ser una
// corrida anterior a toID (mismo target). Se testea contra fixtures armados a
// mano (spec/08-plan-de-implementacion.md, "Fase 6") — no depende de que
// ninguna otra fase (providers/checks/scanner) haya corrido de verdad, solo
// de que existan Run/Asset/Finding/IntelRecord/Signal ya persistidos.
func (s *Store) Diff(ctx context.Context, fromID, toID int64) (DiffResult, error) {
	fromRun, err := s.getRunOrErr(ctx, fromID)
	if err != nil {
		return DiffResult{}, err
	}
	toRun, err := s.getRunOrErr(ctx, toID)
	if err != nil {
		return DiffResult{}, err
	}
	if fromRun.TargetID != toRun.TargetID {
		return DiffResult{}, fmt.Errorf("%w: run %d es del target %d, run %d es del target %d",
			ErrDiffTargetMismatch, fromID, fromRun.TargetID, toID, toRun.TargetID)
	}
	if fromRun.ID >= toRun.ID {
		return DiffResult{}, fmt.Errorf("%w: run %d no es anterior a run %d", ErrDiffInvalidOrder, fromID, toID)
	}

	assets, err := s.ListAssetsByTarget(ctx, fromRun.TargetID)
	if err != nil {
		return DiffResult{}, fmt.Errorf("diff: listando assets: %w", err)
	}
	assetsPorID := make(map[int64]domain.Asset, len(assets))
	for _, a := range assets {
		assetsPorID[a.ID] = a
	}

	findingsFrom, err := s.ListFindingsByRun(ctx, fromID)
	if err != nil {
		return DiffResult{}, fmt.Errorf("diff: listando findings del run %d: %w", fromID, err)
	}
	findingsTo, err := s.ListFindingsByRun(ctx, toID)
	if err != nil {
		return DiffResult{}, fmt.Errorf("diff: listando findings del run %d: %w", toID, err)
	}
	intelFrom, err := s.ListIntelRecordsByRun(ctx, fromID)
	if err != nil {
		return DiffResult{}, fmt.Errorf("diff: listando intel del run %d: %w", fromID, err)
	}
	intelTo, err := s.ListIntelRecordsByRun(ctx, toID)
	if err != nil {
		return DiffResult{}, fmt.Errorf("diff: listando intel del run %d: %w", toID, err)
	}
	signalsFrom, err := s.ListSignalsByRunAll(ctx, fromID)
	if err != nil {
		return DiffResult{}, fmt.Errorf("diff: listando signals del run %d: %w", fromID, err)
	}
	signalsTo, err := s.ListSignalsByRunAll(ctx, toID)
	if err != nil {
		return DiffResult{}, fmt.Errorf("diff: listando signals del run %d: %w", toID, err)
	}

	intelCambiada, err := diffIntel(intelFrom, intelTo)
	if err != nil {
		return DiffResult{}, err
	}

	result := DiffResult{FromRunID: fromID, ToRunID: toID, Assets: assetsPorID}
	result.AssetsNuevos = diffAssetsNuevos(assets, fromRun.ID, toRun.ID)
	result.AssetsDesaparecidos = diffAssetsDesaparecidos(assetsPorID, findingsFrom, intelFrom, findingsTo, intelTo)
	result.PuertosNuevos, result.PuertosCerrados = diffFindings(findingsFrom, findingsTo)
	result.IntelCambiada = intelCambiada
	result.CategoriasNoComparables = categoriasNoComparables(fromRun.ChecksSelected, toRun.ChecksSelected, signalsFrom, signalsTo)
	result.SignalsNuevas, result.SignalsResueltas = diffSignals(signalsFrom, signalsTo, result.CategoriasNoComparables)

	return result, nil
}

// diffAssetsNuevos: un Asset es nuevo si alguna corrida posterior a from y
// hasta to (inclusive) lo descubrió por primera vez — no solo to
// exactamente, porque otra corrida intermedia del mismo target pudo haberlo
// encontrado primero (spec/05: "entre from y to").
func diffAssetsNuevos(assets []domain.Asset, fromID, toID int64) []domain.Asset {
	var nuevos []domain.Asset
	for _, a := range assets {
		if a.FirstSeenRunID > fromID && a.FirstSeenRunID <= toID {
			nuevos = append(nuevos, a)
		}
	}
	// ListAssetsByTarget no garantiza ningún orden (sin ORDER BY) — se
	// ordena acá explícitamente por ID, mismo criterio que el resto de las
	// funciones diff* (diffAssetsDesaparecidos/diffFindings/diffSignals),
	// en vez de depender del orden implícito que hoy devuelve SQLite.
	sort.Slice(nuevos, func(i, j int) bool { return nuevos[i].ID < nuevos[j].ID })
	return nuevos
}

// diffAssetsDesaparecidos: un Asset "desaparece" si tenía Finding o
// IntelRecord en from pero ninguno de los dos en to (spec/05) — no alcanza
// con no estar en assets_nuevos, un Asset descubierto hace varias corridas
// puede simplemente no haber tenido nada que reportar en from tampoco, y eso
// no es una desaparición.
func diffAssetsDesaparecidos(assetsPorID map[int64]domain.Asset, findingsFrom []domain.Finding, intelFrom []domain.IntelRecord, findingsTo []domain.Finding, intelTo []domain.IntelRecord) []domain.Asset {
	presentesFrom := map[int64]bool{}
	for _, f := range findingsFrom {
		presentesFrom[f.AssetID] = true
	}
	for _, r := range intelFrom {
		if r.AssetID != nil {
			presentesFrom[*r.AssetID] = true
		}
	}
	presentesTo := map[int64]bool{}
	for _, f := range findingsTo {
		presentesTo[f.AssetID] = true
	}
	for _, r := range intelTo {
		if r.AssetID != nil {
			presentesTo[*r.AssetID] = true
		}
	}

	var desaparecidos []domain.Asset
	for assetID := range presentesFrom {
		if presentesTo[assetID] {
			continue
		}
		if a, ok := assetsPorID[assetID]; ok {
			desaparecidos = append(desaparecidos, a)
		}
	}
	sort.Slice(desaparecidos, func(i, j int) bool { return desaparecidos[i].ID < desaparecidos[j].ID })
	return desaparecidos
}

type findingKey struct {
	assetID int64
	port    int
}

// diffFindings empareja por (asset_id, port) — spec/05: "nuevo / cerrado,
// igual criterio que el diseño original".
func diffFindings(from, to []domain.Finding) (nuevos, cerrados []domain.Finding) {
	fromByKey := make(map[findingKey]domain.Finding, len(from))
	for _, f := range from {
		fromByKey[findingKey{f.AssetID, f.Port}] = f
	}
	toByKey := make(map[findingKey]domain.Finding, len(to))
	for _, f := range to {
		toByKey[findingKey{f.AssetID, f.Port}] = f
	}

	for k, f := range toByKey {
		if _, ok := fromByKey[k]; !ok {
			nuevos = append(nuevos, f)
		}
	}
	for k, f := range fromByKey {
		if _, ok := toByKey[k]; !ok {
			cerrados = append(cerrados, f)
		}
	}
	sort.Slice(nuevos, func(i, j int) bool { return nuevos[i].ID < nuevos[j].ID })
	sort.Slice(cerrados, func(i, j int) bool { return cerrados[i].ID < cerrados[j].ID })
	return nuevos, cerrados
}

type intelKey struct {
	assetID  int64
	hasAsset bool
	provider domain.IntelProvider
}

func intelKeyOf(r domain.IntelRecord) intelKey {
	if r.AssetID == nil {
		return intelKey{provider: r.Provider}
	}
	return intelKey{assetID: *r.AssetID, hasAsset: true, provider: r.Provider}
}

// diffIntel compara, por (asset, provider), el summary de from contra el de
// to campo por campo — spec/05: "cualquier diferencia... se reporta como
// entrada de intel_cambiada". Si un run no tiene registro para esa clave (el
// provider no se consultó, o no se consultaba todavía), el lado ausente
// aparece como campos "nuevos"/"eliminados" en vez de excluirse — un dato de
// intel que aparece por primera vez es en sí mismo una diferencia real (ej.
// Shodan agregando visibilidad que antes no existía). Un summary que no
// deserializa (dato corrupto en la DB) es un error duro, no best-effort —
// mismo criterio que GetRun con providers_queried/checks_selected: acá no
// hay red de por medio que pueda fallar legítimamente, así que un JSON
// inválido es una invariante rota, no vale la pena seguir comparando en
// silencio.
func diffIntel(from, to []domain.IntelRecord) ([]IntelChange, error) {
	fromByKey := latestIntelByKey(from)
	toByKey := latestIntelByKey(to)

	claves := map[intelKey]bool{}
	for k := range fromByKey {
		claves[k] = true
	}
	for k := range toByKey {
		claves[k] = true
	}

	var cambios []IntelChange
	for k := range claves {
		recFrom, tieneFrom := fromByKey[k]
		recTo, tieneTo := toByKey[k]

		var antesMap, despuesMap map[string]json.RawMessage
		if tieneFrom {
			if err := json.Unmarshal(recFrom.Summary, &antesMap); err != nil {
				return nil, fmt.Errorf("diff: summary corrupto en intel_record %d: %w", recFrom.ID, err)
			}
		}
		if tieneTo {
			if err := json.Unmarshal(recTo.Summary, &despuesMap); err != nil {
				return nil, fmt.Errorf("diff: summary corrupto en intel_record %d: %w", recTo.ID, err)
			}
		}

		for _, campo := range unionKeys(antesMap, despuesMap) {
			antes := antesMap[campo]
			despues := despuesMap[campo]
			if jsonEqual(antes, despues) {
				continue
			}
			var assetID *int64
			if k.hasAsset {
				id := k.assetID
				assetID = &id
			}
			cambios = append(cambios, IntelChange{
				AssetID: assetID, Provider: k.provider, Campo: campo, Antes: antes, Despues: despues,
			})
		}
	}

	sort.Slice(cambios, func(i, j int) bool {
		if cambios[i].Provider != cambios[j].Provider {
			return cambios[i].Provider < cambios[j].Provider
		}
		if cambios[i].Campo != cambios[j].Campo {
			return cambios[i].Campo < cambios[j].Campo
		}
		return assetIDMenor(cambios[i].AssetID, cambios[j].AssetID)
	})
	return cambios, nil
}

// assetIDMenor ordena punteros *int64 tratando nil (intel a nivel Target)
// como "menor que" cualquier asset puntual — usado como desempate estable en
// sort.Slice cuando dos entradas comparten los demás criterios de orden
// (mismo Provider+Campo, distinto Asset: caso real cuando el mismo campo de
// un provider cambia para varios assets en la misma corrida).
func assetIDMenor(a, b *int64) bool {
	if a == nil {
		return b != nil
	}
	if b == nil {
		return false
	}
	return *a < *b
}

// latestIntelByKey: si hubiera más de un IntelRecord para la misma clave
// dentro del mismo run (no debería pasar en el flujo normal — cada provider
// se consulta una vez por asset por run), se queda con el más reciente por
// queried_at en vez de uno arbitrario.
func latestIntelByKey(records []domain.IntelRecord) map[intelKey]domain.IntelRecord {
	out := make(map[intelKey]domain.IntelRecord, len(records))
	for _, r := range records {
		k := intelKeyOf(r)
		actual, ok := out[k]
		if !ok || r.QueriedAt.After(actual.QueriedAt) {
			out[k] = r
		}
	}
	return out
}

func unionKeys(a, b map[string]json.RawMessage) []string {
	seen := map[string]bool{}
	var keys []string
	for k := range a {
		if !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	for k := range b {
		if !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

// jsonEqual compara dos json.RawMessage por valor, no por bytes — el mismo
// dato puede llegar con distinto formato (espacios, orden de claves) entre
// una respuesta cacheada y una fresca sin que eso sea un cambio real.
func jsonEqual(a, b json.RawMessage) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	var av, bv any
	if err := json.Unmarshal(a, &av); err != nil {
		return string(a) == string(b)
	}
	if err := json.Unmarshal(b, &bv); err != nil {
		return string(a) == string(b)
	}
	return reflect.DeepEqual(av, bv)
}

type signalKey struct {
	assetID  int64
	hasAsset bool
	category string
	title    string
}

func signalKeyOf(sg domain.Signal) signalKey {
	if sg.AssetID == nil {
		return signalKey{category: string(sg.Category), title: sg.Title}
	}
	return signalKey{assetID: *sg.AssetID, hasAsset: true, category: string(sg.Category), title: sg.Title}
}

// diffSignals empareja por (asset_id, category, title) — spec/05. Las
// categorías en noComparables se excluyen de ambos lados antes de comparar.
func diffSignals(from, to []domain.Signal, noComparables []string) (nuevas, resueltas []domain.Signal) {
	excluida := make(map[string]bool, len(noComparables))
	for _, c := range noComparables {
		excluida[c] = true
	}

	fromByKey := make(map[signalKey]domain.Signal)
	for _, sg := range from {
		if excluida[string(sg.Category)] {
			continue
		}
		fromByKey[signalKeyOf(sg)] = sg
	}
	toByKey := make(map[signalKey]domain.Signal)
	for _, sg := range to {
		if excluida[string(sg.Category)] {
			continue
		}
		toByKey[signalKeyOf(sg)] = sg
	}

	for k, sg := range toByKey {
		if _, ok := fromByKey[k]; !ok {
			nuevas = append(nuevas, sg)
		}
	}
	for k, sg := range fromByKey {
		if _, ok := toByKey[k]; !ok {
			resueltas = append(resueltas, sg)
		}
	}
	sort.Slice(nuevas, func(i, j int) bool { return nuevas[i].ID < nuevas[j].ID })
	sort.Slice(resueltas, func(i, j int) bool { return resueltas[i].ID < resueltas[j].ID })
	return nuevas, resueltas
}

// categoriaSeleccionada replica el criterio de runner.checkHabilitado
// (internal/runner/checks.go) sin importar ese paquete — store no depende de
// runner (sería un ciclo, runner ya depende de store) y es una regla lo
// bastante chica como para no justificar extraerla a un paquete compartido
// solo para esto.
func categoriaSeleccionada(seleccion []string, categoria string) bool {
	if len(seleccion) == 0 {
		return true
	}
	for _, s := range seleccion {
		if s == "all" || s == categoria {
			return true
		}
	}
	return false
}

// categoriasNoComparables cruza checks_selected de from/to contra las
// categorías que realmente aparecen en las señales de alguno de los dos runs
// (spec/05) — "breach" queda afuera siempre: la generan providers
// (runner/providers.go), nunca aparece en checks_selected, así que aplicarle
// esta regla la marcaría "no comparable" en toda corrida sin excepción.
func categoriasNoComparables(fromSel, toSel []string, signalsFrom, signalsTo []domain.Signal) []string {
	presentes := map[string]bool{}
	for _, sg := range signalsFrom {
		presentes[string(sg.Category)] = true
	}
	for _, sg := range signalsTo {
		presentes[string(sg.Category)] = true
	}

	var noComparables []string
	for cat := range presentes {
		if cat == string(domain.SignalCategoryBreach) {
			continue
		}
		if !categoriaSeleccionada(fromSel, cat) || !categoriaSeleccionada(toSel, cat) {
			noComparables = append(noComparables, cat)
		}
	}
	sort.Strings(noComparables)
	return noComparables
}
