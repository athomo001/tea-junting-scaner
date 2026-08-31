# 03 — Fuentes externas

Todo lo que `tjscan` consulta fuera del objetivo. Regla común: **una fuente sin API key
configurada se deshabilita en silencio y la corrida sigue**; una que falla o da timeout
se registra como advertencia en `runs.error` y tampoco rompe la corrida.

Las keys se cargan por variables de entorno (ver [`.env.example`](../.env.example)) o
desde la pantalla de Configuración de la web (`http://localhost:8090/config`), donde
quedan persistidas en la base del servidor. Una key guardada ahí pisa a la variable de
entorno equivalente. Nunca se loguean ni se devuelven en una respuesta: lo único que se
expone es "configurada: sí/no".

---

## Fuentes que no necesitan configuración

Corren siempre, sin key.

| Fuente | Endpoint | Para qué |
|---|---|---|
| DNS | Resolver del sistema | A/AAAA, MX, TXT, NS, PTR, CNAME |
| WHOIS / RDAP | `https://rdap.org` (bootstrap público, redirige al RDAP del registro correcto) | Registrante, organización, fechas de registro. El campo **organización** alimenta la generación de nombres de bucket |
| Certificate Transparency | `https://crt.sh` | Enumeración de subdominios |
| MTA-STS | `https://mta-sts.<dominio>/.well-known/mta-sts.txt` | Política de TLS del correo |
| CISA KEV | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | Catálogo de CVEs explotados activamente |
| Feodo Tracker | `https://feodotracker.abuse.ch/downloads/ipblocklist.json` | IPs de C2 de botnets bancarias |
| NVD | `https://services.nvd.nist.gov/rest/json/cves/2.0` | CVEs por versión de CMS. Sin key el límite es 5 requests cada 30 s |
| S3 / Azure / GCS / DigitalOcean Spaces | Endpoints públicos de cada uno | Verificación de buckets abiertos |

---

## Proveedores de inteligencia (OSINT)

Todos opcionales. `tjscan providers` (o `GET /api/v1/providers`) lista cuáles están
habilitados, sin mostrar nunca el valor de la key.

| Proveedor | Variable de entorno | Se consulta | Qué devuelve |
|---|---|---|---|
| **Shodan** | `TJSCAN_SHODAN_API_KEY` | Una vez por Asset con IP | Organización, ISP, sistema operativo, tags, puertos abiertos conocidos y **CVEs** (`vulns`) |
| **VirusTotal** | `TJSCAN_VIRUSTOTAL_API_KEY` | Una vez por Asset con IP | Votos maliciosos e inofensivos, categorías |
| **AbuseIPDB** | `TJSCAN_ABUSEIPDB_API_KEY` | Una vez por Asset con IP | Score de abuso de los últimos 90 días, total de reportes, si está en whitelist |
| **Hunter.io** | `TJSCAN_HUNTER_API_KEY` | Una vez por objetivo | Patrón de email corporativo y direcciones encontradas |
| **HIBP** | `TJSCAN_HIBP_API_KEY` | Encadenado: sobre los emails que trajo Hunter.io | En cuántas brechas conocidas aparece cada email |
| **Dehashed** | `TJSCAN_DEHASHED_EMAIL` + `TJSCAN_DEHASHED_API_KEY` | Una vez por objetivo | Registros de credenciales filtradas del dominio y qué campos quedaron expuestos |

Los CVEs que trae Shodan son los que después se cruzan contra CISA KEV. **Sin Shodan no
hay cruce con KEV.**

**HIBP depende de Hunter.io.** Si Hunter.io no está configurado o no encuentra emails,
HIBP no tiene nada que consultar y no corre.

---

## Backends de dorking

Los tres son opcionales e independientes entre sí.

| Backend | Variables | Notas |
|---|---|---|
| Google Programmable Search | `TJSCAN_GOOGLE_CSE_API_KEY` + `TJSCAN_GOOGLE_CSE_CX` | Necesita además un motor de búsqueda configurado (`cx`) del lado del usuario. Free tier de 100 queries/día |
| Brave Search | `TJSCAN_BRAVE_SEARCH_API_KEY` | Independiente de Google, cuota propia |
| GitHub Code Search | `TJSCAN_GITHUB_TOKEN` | Busca secretos filtrados en repos públicos que mencionen el dominio |

---

## Feeds de abuse.ch con autenticación

abuse.ch cambió su política: ahora exige un `Auth-Key` gratuito (registro en
`auth.abuse.ch`) incluso para endpoints que antes eran públicos. Feodo Tracker es el
único de los tres que sigue sin auth.

| Feed | Variable | Endpoint |
|---|---|---|
| ThreatFox | `TJSCAN_THREATFOX_AUTH_KEY` | `https://threatfox-api.abuse.ch/api/v1/` |
| URLhaus | `TJSCAN_URLHAUS_AUTH_KEY` | `https://urlhaus-api.abuse.ch/v1/host/` |

---

## Cache y rate limiting

### Cache

Se guarda la respuesta **cruda** de cada fuente en SQLite, para no repetir llamadas entre
corridas del mismo objetivo.

| Fuente | TTL |
|---|---|
| WHOIS / RDAP (del objetivo y de las variantes de typosquat) | 24 h |
| crt.sh | 60 min |
| Providers | según configuración |
| DNS | no se cachea |

Se controla con `--cache-mode`:

- `enabled` (default): lee y escribe.
- `bypass`: fuerza una llamada real esta corrida, pero refresca la cache para la próxima.
- `disabled`: no lee ni escribe.

### Rate limiting

Cada fuente tiene su propio bucket con backoff adaptativo: ante un fallo el delay se
duplica con jitter, ante un éxito se reduce al 75 %. Un proveedor caído o limitado no
frena al resto.

### Timeouts

| Operación | Timeout |
|---|---|
| DNS | 5 s |
| crt.sh | 5 s |
| WHOIS/RDAP, providers, dorking, threat intel, NVD | 10 s |
| Pre-filtro TCP | 250 ms |
| HTTP: conexión / headers / total | 3 s / 5 s / 8 s |

---

## Diagnóstico de conectores

La interfaz web muestra el estado en vivo de cada conector, distinguiendo tres casos que
se ven parecidos pero no lo son:

- **Configurado y respondiendo** con datos.
- **Configurado y respondiendo, sin datos indexados** para ese objetivo — no es un error,
  es que la fuente no sabe nada de ese host.
- **Fallo de API** (key inválida, cuota agotada, servicio caído).
