package providers

// Kind distingue cómo se invoca cada provider — mismo Provider, mismo
// método Query(ctx, deps, asset), pero el registry le agrega el contexto de
// "una vez por Asset" vs "una vez por Target" (spec/02-arquitectura.md: "un
// flag simple, no una segunda interfaz").
type Kind string

const (
	// KindPerAsset se consulta una vez por cada Asset con IP conocida
	// (Shodan, VirusTotal, AbuseIPDB).
	KindPerAsset Kind = "asset"
	// KindPerTarget se consulta una única vez por run, contra el asset
	// "raíz" del Target — el IntelRecord resultante se guarda con
	// asset_id=null (Hunter.io, Dehashed).
	KindPerTarget Kind = "target"
)

// Registration combina un Provider con su Kind — ver Registry().
type Registration struct {
	Provider Provider
	Kind     Kind
}

// Registry devuelve el catálogo completo de providers conectables que
// implementan Provider (todos salvo HIBP, ver hibp.go) en el orden en que
// se anuncian. cfg decide cuáles están habilitados (Enabled()), no cuáles
// existen — agregar una fuente nueva es agregar una línea acá.
func Registry() []Registration {
	return []Registration{
		{Provider: ShodanProvider{}, Kind: KindPerAsset},
		{Provider: VirusTotalProvider{}, Kind: KindPerAsset},
		{Provider: AbuseIPDBProvider{}, Kind: KindPerAsset},
		{Provider: HunterIOProvider{}, Kind: KindPerTarget},
		{Provider: DehashedProvider{}, Kind: KindPerTarget},
	}
}

// AllNamed devuelve los 6 providers del catálogo (incluyendo HIBP, que no
// implementa Provider) solo con su nombre — lo usa `tjscan providers` / GET
// /api/v1/providers para listar cuáles están habilitados, sin necesitar el
// resto de la maquinaria de Query (spec/04-api-y-cli.md: "nunca muestra el
// valor de la key").
func AllNamed() []Named {
	return []Named{
		ShodanProvider{}, VirusTotalProvider{}, AbuseIPDBProvider{},
		HunterIOProvider{}, HIBPProvider{}, DehashedProvider{},
	}
}
