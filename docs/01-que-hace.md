# 01 — Qué hace esta aplicación

## En una frase

`tjscan` (Tea Junting Scaner) toma **un dominio o una IP** y produce un inventario de la
superficie de ataque externa de esa organización, más un listado de hallazgos de
seguridad sobre ese inventario, guardado en una base SQLite para poder comparar corridas
en el tiempo.

Es una herramienta de **Threat Hunting Externo / Attack Surface Management (ASM)**: mira
la organización desde afuera, como la vería un atacante que sólo conoce el nombre del
dominio.

## Qué NO es

- **No es un escáner de vulnerabilidades tipo Nessus/OpenVAS**: no lanza exploits, no
  hace fuzzing ni prueba payloads. Verifica configuración y exposición.
- **No es un escáner de red interna**: rechaza cualquier objetivo que resuelva a una IP
  privada, loopback, link-local o multicast (protección SSRF / DNS-rebinding).
- **No es un pentest**: no intenta autenticarse, no hace fuerza bruta de credenciales ni
  de directorios masiva. Prueba un set corto y fijo de rutas conocidas.
- **No hace análisis TLS exhaustivo tipo SSL Labs / testssl.sh**: cubre versiones,
  Perfect Forward Secrecy y el certificado, no el catálogo completo de cifrados.

---

## Los tres vocabularios del reporte

Todo lo que produce una corrida cae en una de estas tres tablas. Importa saberlo porque
la UI y los reportes están organizados así:

| Concepto | Qué es | Ejemplo |
|---|---|---|
| **Asset** | Un host descubierto que pertenece al objetivo | `api.example.com → 203.0.113.10` |
| **Finding** | Un puerto/servicio que respondió durante el escaneo activo | `203.0.113.10:8443 → HTTPS 200, nginx, "Panel Admin"` |
| **Signal** | Una **observación derivada de un análisis** — el hallazgo propiamente dicho | `"DMARC ausente" (severidad alta)` |
| **IntelRecord** | Dato crudo recibido de una fuente externa | Respuesta de Shodan para esa IP |

Las **Signal** son las que responden "¿qué encontró?". Tienen categoría (una de las 13),
severidad (`info` < `low` < `medium` < `high`) y un flag `passive` que dice si para
obtenerla hubo que tocar al objetivo o no.

---

## Pasivo vs. activo: la regla central

| | **Pasivo** | **Activo** |
|---|---|---|
| ¿Toca al objetivo? | No, nunca | Sí, abre conexiones TCP/TLS/HTTP |
| ¿Qué consulta? | DNS, WHOIS/RDAP, crt.sh, APIs de terceros, feeds públicos | Los puertos y el servidor web del objetivo |
| ¿Requiere autorización? | No | **Sí, explícita** |
| Cómo se activa | Es el default: `tjscan run --target example.com` | `--active --i-am-authorized` (CLI) / checkbox de confirmación (web) |

Si se pide `--active` sin `--i-am-authorized`, la corrida se rechaza con el error
`active_scan_not_authorized` **antes de mandar un solo paquete**.

---

## El flujo de una corrida, paso a paso

### 0. Validación del objetivo — *pasivo*

Se clasifica el objetivo como dominio o IP. Si es dominio, se resuelve; si el objetivo (o
cualquiera de sus IPs) es privada / loopback / link-local (incluye `169.254.0.0/16`, el
rango de metadata de cloud) / multicast, la corrida se rechaza con
`target_resolves_private`. Esto evita que la herramienta se use como pivote hacia la red
interna de quien la corre.

### 1. Reconocimiento pasivo

| Paso | Fuente | Qué trae | Cache |
|---|---|---|---|
| DNS | Resolver del sistema | A/AAAA, MX, TXT, NS (o PTR si el objetivo es una IP) | no se cachea |
| WHOIS / RDAP | `rdap.org` (bootstrap público) | Registrante, organización, fechas, servidores de nombre | 24 h |
| Subdominios | `crt.sh` (Certificate Transparency) | Todos los hostnames que alguna vez tuvieron certificado | 60 min |

Cada hostname descubierto se guarda como **Asset** y se intenta resolver su IP.

> El campo **organización** del WHOIS es el que después alimenta la generación de nombres
> de bucket (paso 4). Sin WHOIS no hay chequeo de storage.

### 2. Proveedores de inteligencia (OSINT) — *pasivo, opcional*

Se consultan sólo los que tengan API key configurada. Detalle en
[03-fuentes-externas.md](03-fuentes-externas.md).

- Por cada Asset con IP: **Shodan**, **VirusTotal**, **AbuseIPDB**.
- Una vez por objetivo: **Hunter.io**, **Dehashed**.
- **HIBP** se encadena: consulta los emails que Hunter.io ya encontró.

### 3. Chequeos pasivos

Corren siempre, tocando sólo DNS y APIs de terceros: `email`, `subtakeover` (la mitad
pasiva), `typosquat`, `dorking`, `threat_intel`.

`threat_intel` corre **después** de los providers a propósito: necesita los CVE que
Shodan ya trajo para poder cruzarlos contra CISA KEV.

### 4. Escaneo activo — *sólo con autorización*

1. **Pre-filtro TCP**: un `connect()` de 250 ms contra cada puerto del perfil elegido.
   Si no abre, no se hace nada más con ese puerto.
2. **Fingerprint HTTP**: si el puerto abrió, un único `GET` (HTTPS en 443/8443/9443/8843,
   HTTP en el resto). Se guarda status, título, `Server`, `Content-Type` y tiempo de
   respuesta como **Finding**.
3. Si el puerto abrió pero **no** habló HTTP y está en la lista de puertos sensibles, se
   genera una Signal de `exposed_ports`.
4. Sobre la respuesta ya descargada corren, **sin pedir nada nuevo**: `headers`, `sri`,
   `tech`, y la parte de `tls` que analiza el certificado.
5. Con requests adicionales: `exposed_paths`, `storage`, la confirmación de
   `subtakeover`, y los handshakes extra de `tls`.

#### Perfiles de puertos

| Perfil | Puertos | Contenido |
|---|---|---|
| `rapido` | 8 | 80, 443, 3000, 5000, 8000, 8080, 8443, 9000 |
| `normal` *(default)* | 36 | los anteriores + 28 puertos de servicios conocidos (SSH, RDP, MySQL, Mongo, LDAP, SMB…) |
| `desarrollo` | 1216 | los comunes + rangos donde suelen quedar servicios de desarrollo (1000-1099, 3000-3099, 4000-4099, 4880-4890, 5000-5099, 5440-5450, 6000-6099, 7000-7099, 8000-8179, 8800-8999, 9000-9199, 9440-9450) |
| `exhaustivo` | 1240 | `normal` ∪ `desarrollo` |

La lista vive en [`configs/ports.default.yaml`](../configs/ports.default.yaml) y va
embebida en el binario.

#### Cómo se conecta (y por qué importa)

- **Dial pinning**: toda conexión va a la **IP ya validada** del Asset. El hostname nunca
  se vuelve a resolver, ni siquiera para seguir un `Location`. Esto cierra la ventana de
  DNS-rebinding entre la validación y la conexión.
- **No sigue redirects automáticamente**: un 3xx se reporta tal cual. La cadena de
  redirects la audita un chequeo aparte, que sigue pinneado.
- **Verificación TLS deshabilitada**: hay que poder inspeccionar un certificado vencido o
  autofirmado, no rechazarlo.
- **Concurrencia 50**, timeouts de 3 s (conexión) / 5 s (headers) / 8 s (total), body
  acotado a 64 KB en el probe y 512 KB en los chequeos de rutas.

### 5. Cierre

Cada paso es *best-effort*: si un chequeo o un provider falla, se registra la advertencia
en `runs.error` y la corrida sigue. Un `Ctrl+C` (o `POST /runs/{id}/cancel`) detiene
nuevas conexiones pero **conserva todo lo ya recolectado**, marcando la corrida como
`cancelled`.

---

## Cómo se invoca

Misma lógica detrás de las dos interfaces — la CLI y la web llaman al mismo `runner`.

```bash
# Pasivo (default)
./tjscan run --target example.com

# Con escaneo activo
./tjscan run --target example.com --active --i-am-authorized --port-profile normal

# Restringir qué corre
./tjscan run --target example.com --checks email,headers,tls
./tjscan run --target example.com --providers shodan,virustotal

# Exportar (el formato se infiere de la extensión)
./tjscan run --target example.com --output reporte.pdf   # .json .csv .txt .pdf

# Historial y comparación
./tjscan list
./tjscan show 42
./tjscan diff 40 42

# Interfaz web + API
./tjscan serve --port 8090
```

La API HTTP (`/api/v1`) expone lo mismo, con progreso en vivo por SSE en
`GET /api/v1/runs/{id}/events`.

### Modos de cache

`--cache-mode enabled|bypass|disabled` controla la cache de crt.sh / WHOIS / providers.
`bypass` fuerza una llamada real esta corrida pero refresca la cache para la próxima;
`disabled` no lee ni escribe.
