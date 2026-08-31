# Plan de mejoras — Tea Junting Scanner

Basado en la ingeniería inversa del proyecto Python original (documentación de trabajo ya
retirada del repositorio). Este documento responde a tres preguntas: ¿qué arreglar ya?,
¿conviene cambiar de lenguaje?, ¿qué capacidades nuevas vale la pena traer?

> **Actualización 1**: se define ir directo a **Go**, con una sola herramienta llamada
> **`tjscan`** que sirve tanto para uso por línea de comandos como para una interfaz web ligera,
> corriendo en un único contenedor Docker (back + front + SQLite si hace falta). El detalle de
> esta arquitectura está en la sección 3.
>
> **Actualización 2 (pivote de alcance)**: `tjscan` dejó de ser un escáner de la LAN interna y
> pasó a ser una herramienta de **threat hunting externo / attack surface management** — se le da
> un dominio o IP y automatiza recon pasivo + OSINT (Shodan/VirusTotal/AbuseIPDB) + escaneo activo
> opcional. La sección 3 de este documento (arquitectura Go/Docker/SQLite) sigue vigente; lo que
> cambió es *qué* se escanea, no *cómo* se empaqueta. El diseño detallado y actualizado con este
> pivote vive en [`spec/`](spec/README.md) — ese es el documento de referencia para implementar;
> este sigue siendo válido como historial de las decisiones de lenguaje/empaquetado.

## TL;DR

1. Antes de nada: hay dos archivos rotos que hay que arreglar o descartar (`web-locals.py` y
   `compilar_mejorado.bat`) — el proyecto tal como está en disco no se puede ejecutar desde
   fuente siguiendo su propio README.
2. **Cambiamos de lenguaje: Go.** No por rendimiento — el escaneo es I/O-bound y `asyncio` ya es
   rápido para esto — sino por distribución: hoy se empaqueta como `.exe` de PyInstaller de
   ~11.5 MB con 1-3s de arranque en frío. Go da un binario estático sin runtime, arranque
   instantáneo, y compila igual de bien para un CLI que para un servidor web embebido.
3. **La herramienta consolidada se llama `tjscan`** (no `tea-junting-scanner`: muy largo para
   escribir en una terminal todos los días) y tiene **dos formas de uso sobre el mismo binario**:
   por comandos (`tjscan scan ...`) y vía navegador (`tjscan serve`, interfaz web liviana).
4. Todo el stack (API + UI + base de datos si aplica) vive en **un solo contenedor Docker**, con
   **SQLite** como única base de datos si se necesita persistencia — sin motor de base de datos
   aparte que administrar.

---

## 1. Arreglos inmediatos (no dependen de ninguna decisión de arquitectura)

- **Reparar o descartar `web-locals.py`**: dado que las otras 5 variantes sí compilan y cubren
  la misma lógica (y algunas la mejoran: `csv-scanner.py` tiene guardado por lotes más gentil,
  `universal-scanner-csv.py` tiene manejo de señales), la opción más barata es **no reparar el
  fragmento corrupto a mano** sino tratar este hallazgo como la señal de que ya es hora de
  consolidar (sección 3) en vez de invertir tiempo arreglando un script que va a ser reemplazado.
- **Eliminar `web-locals-corrupted.py`**: es un duplicado exacto sin valor.
- **Reparar o eliminar `compilar_mejorado.bat`**: mismo razonamiento — si se consolida el
  proyecto, el script de compilación se reescribe de cero de todas formas.
- **Sacar del árbol versionado**: los `*.csv`/`*.txt` de resultados reales sueltos en la raíz, y
  revisar `redes.txt` y los `test-*.py` con IPs/nombres reales hardcodeados (`10.0.100.0/24`,
  `10.0.100.13`, `"Netics"`) antes de compartir el repo con nadie más.
- **Fijar versión en `requirements.txt`** (`aiohttp>=3.9,<4`) para no romper builds futuros sin
  aviso.

## 2. La pregunta del lenguaje

### Por qué Python + asyncio no es el problema de fondo

El escaneo es 100% I/O-bound (esperar respuestas TCP/HTTP). `asyncio` + `aiohttp` con 25-50
conexiones concurrentes ya satura razonablemente bien el ancho de banda de escaneo disponible —
reescribir solo la parte de "hacer requests concurrentes" en otro lenguaje no va a hacer el
escaneo dramáticamente más rápido. El techo real de velocidad hoy es la falta de un pre-filtro de
puertos abiertos (hallazgo #5 en la investigación), no el lenguaje.

### Dónde sí pesa el lenguaje: la distribución

El propio proyecto declara su objetivo como "funciona en Windows sin compiladores C++",
"compatible con políticas corporativas estrictas", "sin necesidad de Python instalado". Para ese
objetivo específico, Python es la opción menos eficiente de las razonables:

| | Python + PyInstaller (actual) | Go (recomendado) |
|---|---|---|
| Tamaño del binario | ~11.5 MB por variante (empaqueta el intérprete completo) | Binario estático, típicamente 5-8 MB, sin runtime que empaquetar |
| Arranque en frío | 1-3s (PyInstaller `--onefile` descomprime a un temp dir cada vez) | Milisegundos |
| Dependencias en el equipo destino | Ninguna (ya es el punto de usar PyInstaller) | Ninguna |
| Concurrencia para I/O | `asyncio` (excelente, maduro) | Goroutines + `net/http` (igual de bien, o mejor: no hay GIL de por medio) |
| Cross-compilar para Windows desde Linux/Mac | No trivial (PyInstaller no cross-compila bien) | Trivial: `GOOS=windows GOARCH=amd64 go build` |
| Curva de aprendizaje para quien mantiene esto hoy | Ninguna (ya está en Python) | Moderada, pero el dominio (escaneo async, parseo de red) se traduce casi 1:1 |

**Decisión: Go**, no Rust. Rust daría binarios aún más pequeños y máxima seguridad de memoria,
pero para una herramienta de este tamaño (unos pocos miles de líneas, sin necesidad de control de
memoria fino) la ganancia de Rust sobre Go no compensa la curva de aprendizaje adicional. Go da
el 90% del beneficio (binario nativo pequeño, sin runtime, cross-compile trivial, concurrencia
simple) con mucha menos fricción — y, como se ve en la sección 3, el mismo binario puede servir
tanto de CLI como de servidor web sin cambiar de stack.

## 3. Arquitectura objetivo: `tjscan` — Go, CLI + web, un solo contenedor

Un solo binario Go, dos formas de invocarlo:

```bash
# Modo comando (igual de rápido que hoy, para quien prefiere terminal)
tjscan discover                                   # solo detectar redes, no escanear
tjscan scan --mode rapido|normal|desarrollo|exhaustivo
tjscan scan --networks redes.txt --output resultados.json
tjscan scan --pivot                               # modo pivoting (prioriza por ARP)
tjscan diff resultado1.json resultado2.json       # qué cambió entre dos escaneos

# Modo servidor (levanta la interfaz web + API en el mismo binario)
tjscan serve --port 8090
```

`tjscan` (nombre corto, se escribe rápido en terminal — reemplaza a `tea-junting-scanner` en
todos los ejemplos anteriores de este documento) es un solo binario Go donde `scan`/`discover`/
`diff` son subcomandos de línea de comandos, y `serve` arranca un servidor HTTP que expone lo
mismo (escanear, ver histórico, comparar escaneos) desde el navegador. Ambos modos comparten el
mismo núcleo — no son dos programas distintos.

### Componentes internos (una sola fuente de verdad cada uno)

- `netdiscovery`: detección de interfaces/ARP/rutas usando `net.Interfaces()` nativo de Go — sin
  parsear texto de `ipconfig`/`arp -a` como hace el proyecto actual, así que desaparece de raíz el
  hallazgo #4 (fragilidad por idioma del sistema).
- `ports`: una única fuente para las listas/rangos de puertos, en un archivo de configuración
  (YAML/JSON) embebido con un default razonable, pero editable sin recompilar.
- `scanner`: el bucle de escaneo concurrente (goroutines) + pre-filtro TCP + extracción de
  título/headers, parametrizado por timeout/concurrencia/lista de puertos.
- `store`: persistencia en **SQLite** (vía un driver Go puro, sin CGO — ej. `modernc.org/sqlite`;
  importante para poder compilar un binario 100% estático, ver Docker más abajo) — guarda cada
  corrida de escaneo con timestamp, para poder listar histórico y calcular `diff` sin depender de
  archivos sueltos.
- `api`: capa HTTP (JSON) que expone escanear/consultar histórico/diff — la usan tanto la propia
  CLI (habla con el núcleo directamente, sin red) como la interfaz web (vía fetch/htmx).
- `web`: la interfaz gráfica. **Recomendación: HTML renderizado en servidor + [htmx](https://htmx.org/)
  + Alpine.js para interactividad puntual**, en vez de una SPA con React/Vue. Motivo: cero build
  de Node/npm, cero `node_modules`, los assets se embeben directamente en el binario Go con
  `go:embed` — la imagen Docker final no necesita nada más que el binario. Una SPA daría una UI
  más "moderna" pero exige un pipeline de build de JS separado (Vite/webpack) solo para producir
  los mismos archivos estáticos que `go:embed` puede servir directo. Si en el futuro la UI crece
  mucho en interactividad, se puede migrar esta capa sin tocar `api`/`scanner`/`store`.

### Docker: un solo contenedor, imagen mínima

Dockerfile multi-stage: una etapa de build (`golang:alpine`) compila `tjscan` con los assets web
embebidos, y la etapa final copia solo el binario a una imagen base mínima (`scratch` o
`gcr.io/distroless/static`) — sin Python, sin Node, sin librerías de sistema que no sean las que
Go ya estatiza. El archivo SQLite se persiste montando un volumen (ej. `/data/tjscan.db`) para que
el histórico sobreviva a un `docker restart`.

```
FROM golang:alpine AS build
...
RUN CGO_ENABLED=0 go build -o /tjscan ./cmd/tjscan

FROM scratch
COPY --from=build /tjscan /tjscan
VOLUME /data
ENTRYPOINT ["/tjscan", "serve", "--db", "/data/tjscan.db"]
```

### Nota técnica: red del contenedor

Esta herramienta es de uso puntual/ad-hoc: se levanta en la máquina desde la que se está
investigando en ese momento (no queda instalada ni corriendo permanentemente en ningún lado), se
usa vía navegador en `localhost`, y se apaga al terminar. Un solo detalle técnico a tener en
cuenta para que el contenedor vea la LAN real que hay que escanear (por defecto Docker aísla al
contenedor en su propia red virtual, sin acceso directo a las interfaces/ARP del host):

- **Linux**: `docker run --network host ...` — soluciona esto sin fricción.
- **Windows/Mac (Docker Desktop)**: el soporte de red host es más limitado (Docker Desktop corre
  dentro de una VM/WSL2), así que conviene probarlo antes de asumir que ve la LAN igual que en
  Linux. Si en la práctica no la ve bien, la alternativa simple es correr el binario Go nativo
  directamente (sin Docker) en esa sesión puntual — sigue siendo el mismo `tjscan`, con o sin
  contenedor, según lo que el sistema operativo de turno permita.

## 4. Capacidades nuevas a incorporar

Ordenadas por relación esfuerzo/valor:

### Alto valor, bajo esfuerzo
- **Pre-filtro TCP rápido** antes del GET HTTP completo (connect scan con timeout de 200-300ms):
  probablemente reduce el tiempo del modo exhaustivo de ~90 min a minutos por `/24`.
- **Salida JSON** (además de CSV/texto) para poder integrar con otras herramientas o pipelines.
- **Modo no interactivo** con flags de línea de comandos — desbloquea automatización total.
- **Diff entre escaneos**: guardar cada escaneo con timestamp y poder comparar dos para ver qué
  servicio apareció o desapareció — es exactamente el caso de uso de "compliance"/"shadow IT" que
  el proyecto ya dice perseguir, pero hoy no lo resuelve (solo da una foto puntual).

### Valor medio
- **Host discovery previo** (ping / ARP) antes de escanear puertos, para saltarse hosts caídos
  por completo en vez de intentar 1500 puertos contra una IP que no responde a nada.
- **Fingerprinting de servicio** más allá del `<title>` y el header `Server`: reconocer paneles
  comunes (Jenkins, Grafana, phpMyAdmin, routers conocidos) por patrones de HTML/headers, para
  que el reporte diga "esto parece un Jenkins" en vez de solo el título crudo de la página.
- **Configuración en archivo** (puertos, timeouts, concurrencia, redes) en vez de constantes en
  código — permite ajustar sin tocar el binario.
- **Paso de confirmación explícito** antes de escanear redes inferidas/vecinas que el
  usuario/operador no listó a mano (ver hallazgo #9) — mantiene la herramienta dentro del alcance
  autorizado.
- **IPv6** — hoy todo el código asume IPv4 exclusivamente.

### Valor a más largo plazo
- ~~Historial + mini dashboard local~~ — ya no es "a futuro": queda cubierto por la arquitectura
  de la sección 3 (`store` en SQLite + interfaz web) desde el primer MVP.
- **Notificación** (webhook/Slack/correo) cuando el diff detecta un servicio nuevo no visto antes
  — convierte la herramienta de "ejecutar manualmente de vez en cuando" a "monitoreo continuo".
- **Perfiles de intensidad** (sigiloso/normal/agresivo) que ajusten concurrencia y timeouts para
  minimizar el riesgo de disparar alertas de un IDS/IPS al escanear redes empresariales.

## 5. Roadmap sugerido

1. **Fase 0 (horas)**: limpieza del proyecto Python actual — arreglar/eliminar los dos archivos
   rotos, sacar datos sensibles sueltos del árbol. No es trabajo perdido: sirve como referencia
   de comportamiento (rangos de puertos, lógica de priorización de gateway, etc.) al portar a Go.
2. **Fase 1 — núcleo `tjscan` en Go, solo CLI**: `netdiscovery` + `ports` + `scanner` +
   `output` (texto/CSV/JSON) + subcomandos `scan`/`discover`. Sin web ni SQLite todavía — es el
   reemplazo directo, en Go, de las 6 variantes Python consolidadas, con feature parity.
3. **Fase 2 — persistencia**: agregar `store` (SQLite) y el subcomando `diff`, para que cada
   escaneo quede guardado con timestamp y se pueda comparar contra el anterior.
4. **Fase 3 — interfaz web**: agregar `api` + `web` (htmx) sobre el mismo núcleo, y el
   subcomando `serve`. En este punto un mismo binario ya cubre "todo por comandos" y "todo por
   navegador".
5. **Fase 4 — Docker**: escribir el Dockerfile multi-stage y validar en el sistema operativo real
   que el contenedor efectivamente ve la LAN a escanear (`--network host` en Linux; probar el
   equivalente en Windows/Mac antes de asumir que funciona igual).
