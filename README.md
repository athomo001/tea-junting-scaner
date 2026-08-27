# tjscan

Herramienta de threat hunting externo / attack surface management: se le da un dominio o una IP
y automatiza recon pasivo (DNS, WHOIS, `crt.sh`), consultas a providers de intel externa
(Shodan, VirusTotal, AbuseIPDB, Hunter.io, HIBP, Dehashed), chequeos de superficie de ataque
(seguridad de correo, cabeceras HTTP, TLS, toma de subdominios, typosquatting, dorking, cruce
contra catálogos de amenazas conocidas) y, opcionalmente y con autorización explícita, un
escaneo activo de puertos/HTTP sobre el objetivo.

Un solo binario Go (`tjscan`), sin runtime que instalar, con dos formas de uso sobre el mismo
core: por línea de comandos y vía una interfaz web liviana (`tjscan serve`). El diseño completo
—modelo de datos, arquitectura, reglas de negocio, catálogo de chequeos, UI/UX y el plan de
implementación por fases— vive en [`spec/`](spec/README.md); ese es el documento de referencia,
no este README.

> Este proyecto empezó como un escáner de redes locales en Python y pivotó a esta herramienta —
> el historial de esa decisión está en [`PLAN-DE-MEJORAS.md`](PLAN-DE-MEJORAS.md), y la
> ingeniería inversa del proyecto original (referencia histórica, ya no vigente) en
> [`investigacion/`](investigacion/README.md).

## Uso responsable

`tjscan` está pensado para investigar objetivos que el usuario está autorizado a investigar
(un dominio/IP propio, o uno cubierto por un engagement de pentesting/bug bounty). El recon
pasivo no toca el objetivo; el escaneo activo sí, y por eso pide una confirmación explícita de
autorización en cada corrida (CLI: `--active --i-am-authorized`; web: un checkbox dedicado) —
ver [`spec/01-general.md`](spec/01-general.md) y
[`spec/05-reglas-de-negocio.md`](spec/05-reglas-de-negocio.md).

## Quick start (Docker)

Con `docker compose` (más cómodo si vas a configurar varias API keys):

```bash
cp .env.example .env   # completar las keys que se tengan — todas opcionales
docker compose up -d --build
```

O con `docker` directo, sin compose:

```bash
docker build -t tjscan .
docker run -d --name tjscan -p 8090:8090 \
  -e TJSCAN_SHODAN_API_KEY=... \
  -v tjscan-data:/data \
  tjscan
```

Abrí `http://localhost:8090`. Ninguna API key es obligatoria — los providers sin key configurada
aparecen deshabilitados en vez de romper la corrida (ver `tjscan providers` / la pantalla de
Configuración). Catálogo completo de variables en [`.env.example`](.env.example); el detalle de
qué hace cada una en [`spec/05-reglas-de-negocio.md`](spec/05-reglas-de-negocio.md) y
[`spec/07-superficie-de-amenaza.md`](spec/07-superficie-de-amenaza.md).

## CLI

```bash
go build -o tjscan ./cmd/tjscan

./tjscan run --target example.com                       # recon pasivo + providers + checks pasivos
./tjscan run --target example.com --output reporte.pdf   # también acepta .json/.csv/.txt
./tjscan run --target example.com --active --i-am-authorized
./tjscan show 42                                          # detalle de una corrida ya guardada
./tjscan diff 40 42                                        # qué cambió entre dos corridas del mismo objetivo
./tjscan providers                                          # qué providers están configurados
./tjscan serve --port 8090                                   # API + interfaz web
```

Tabla completa de subcomandos/flags y de los endpoints HTTP equivalentes en
[`spec/04-api-y-cli.md`](spec/04-api-y-cli.md).

## Desarrollo

```bash
go build ./...
go test ./...
```

Sin Node/npm: la interfaz web es `html/template` + htmx + Alpine.js vendorizados
(`internal/web/static/vendor/`), embebidos en el binario con `go:embed` — no hay paso de build de
frontend aparte. `internal/` sigue la separación de capas de
[`spec/02-arquitectura.md`](spec/02-arquitectura.md): `cli/` y `api/` son las únicas capas que
importan el core (`recon`/`providers`/`scanner`/`checks`/`store`/`report`) directamente; `web/`
solo llama a `api/`.

## Licencia

```text
tjscan — threat hunting externo / attack surface management
Copyright (C) 2026  Athan Espinoza

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.
```

Texto completo en [`LICENSE`](LICENSE).
