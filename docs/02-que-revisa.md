# 02 — Qué revisa y cómo lo revisa

Catálogo completo de chequeos. Cada uno indica si es **pasivo** (no toca al objetivo) o
**activo** (sí lo toca, requiere autorización), y qué severidad reporta.

Severidades, de menor a mayor: `info` → `low` → `medium` → `high`.

Selección por corrida: `--checks email,tls,headers` (default: todas). Nombres válidos:
`ports`, `email`, `headers`, `sri`, `storage`, `exposed_paths`, `subtakeover`, `tls`,
`tech`, `typosquat`, `dorking`, `threat_intel`.

> Dos nombres que confunden: `ports` se puede pedir en `--checks` pero no genera una
> categoría propia de hallazgo — es el escaneo de puertos/HTTP en sí, del que dependen
> `headers`, `sri`, `tech`, `tls` y `exposed_paths`. Al revés, `exposed_ports` y `breach`
> sí son categorías de hallazgo pero no se piden por separado: salen del escaneo y de los
> providers respectivamente.

---

## 1. Seguridad de correo — `email` (pasivo, sólo dominios)

Se consultan registros TXT del DNS más un `GET` a la política de MTA-STS. Nada de esto
toca la infraestructura del objetivo: son consultas al DNS público.

| Chequeo | Cómo lo revisa | Reporta |
|---|---|---|
| SPF | TXT del dominio, busca el que empieza con `v=spf1` | Ausente → `medium` |
| SPF permisivo | Busca `+all` dentro del registro | → `high` (cualquier IP puede enviar correo en tu nombre) |
| SPF sobrepasado | Cuenta mecanismos que disparan lookup DNS (`include`, `a`, `mx`, `ptr`, `exists`, `redirect`) | Más de 10 → `low` (rompe el RFC 7208, el SPF deja de evaluarse) |
| DMARC | TXT en `_dmarc.<dominio>`, busca `v=DMARC1` | Ausente → `high` |
| DMARC en monitoreo | Lee el tag `p=` | `p=none` → `medium` (sólo reporta, no bloquea nada) |
| DKIM | Prueba 6 selectores comunes contra `<selector>._domainkey.<dominio>`: `default`, `google`, `selector1`, `selector2`, `k1`, `mail` | Ninguno responde → `low` |
| MTA-STS | TXT en `_mta-sts.<dominio>` (`v=STSv1`) **y** `GET https://mta-sts.<dominio>/.well-known/mta-sts.txt` | Falta cualquiera de los dos → `low` |
| BIMI | TXT en `default._bimi.<dominio>` | Presente → `info`. Ausente no reporta nada (no es una falla) |

**Limitación conocida en DKIM**: sólo se prueban selectores comunes. Si la organización
usa un selector propio (`mail2024._domainkey`, por ejemplo), el chequeo lo va a reportar
como ausente. Sin acceso a un correo real enviado por el dominio no hay forma de
enumerar el selector.

---

## 2. Cabeceras HTTP — `headers` (activo, sin requests adicionales)

Todo esto se computa sobre la respuesta que el escaneo de puertos **ya descargó**. No
manda tráfico extra, salvo el seguimiento de la cadena de redirects.

### Cabeceras ausentes

| Cabecera | Severidad si falta |
|---|---|
| `Strict-Transport-Security` (HSTS) | `medium` — sólo se evalúa sobre HTTPS |
| `Content-Security-Policy` | `medium` |
| `X-Frame-Options` | `medium` |
| `X-Content-Type-Options` | `low` |
| `Referrer-Policy` | `low` |
| `Permissions-Policy` | `low` |

### HSTS presente pero débil

No alcanza con que el header esté: también se analiza su valor.

| Condición | Reporta |
|---|---|
| Sin `max-age` parseable | `medium` |
| `max-age` menor a 15.768.000 s (6 meses) | `low` — cada vez que expira se reabre la ventana de downgrade |
| Sin `includeSubDomains` | `low` — los subdominios quedan sin cubrir |

### CSP presente pero débil

Se lee `script-src`, y si no existe, `default-src` como fallback.

| Condición | Reporta |
|---|---|
| Contiene `'unsafe-inline'` o `'unsafe-eval'` | `medium` — anula buena parte de la protección contra XSS |
| Contiene un origen que no restringe nada: `*`, `http:`, `https:`, `data:` o `''` | `low` |

### CORS y cookies

| Chequeo | Cómo | Reporta |
|---|---|---|
| CORS peligroso | `Access-Control-Allow-Origin: *` **junto con** `Access-Control-Allow-Credentials: true` | `high` — cualquier origen puede leer respuestas autenticadas |
| Cookies inseguras | Cada `Set-Cookie` por separado; exige `Secure`, `HttpOnly` y `SameSite` con valor real (`Lax`/`Strict`/`None`) | Una señal `medium` por cookie, listando qué le falta |

### Cadena de redirects

El probe no sigue redirects (seguir un `Location` saltaría fuera del dial pinning). Este
chequeo la sigue aparte, hasta 5 saltos, siempre pinneado a la misma IP. Si un salto
apunta a otro host, se registra ese salto pero no se sigue más allá.

| Condición | Reporta |
|---|---|
| La cadena empezó en HTTPS y en algún salto vuelve a HTTP | `medium` — downgrade |
| La cadena pasa por HTTP sin haber empezado en HTTPS (típico `http → http → https`) | `low` — ventana de interceptación evitable |

---

## 3. Subresource Integrity — `sri` (activo, sin requests adicionales)

Sobre el HTML ya descargado, busca `<script src=...>` y `<link rel="stylesheet" href=...>`
que apunten a un **host distinto** al de la página y **no** tengan atributo `integrity`.

Riesgo de cadena de suministro: si ese CDN externo se compromete, el sitio ejecuta lo que
sea que sirva. Una señal `medium` por recurso. Las URLs relativas se consideran del mismo
origen y no se reportan.

---

## 4. TLS y certificados — `tls` (activo)

### Sobre el certificado ya negociado (sin requests adicionales)

| Chequeo | Reporta |
|---|---|
| Certificado vencido | `high` |
| Vence en 30 días o menos | `medium` |
| Autofirmado | `medium` |
| Vigencia mayor a 398 días | `low` — excede el límite del CA/Browser Forum, típico de CA privada o emisión mal configurada |
| Sin URL de CRL ni OCSP | `low` — no hay forma de revocarlo |

Además, cada **SAN** (Subject Alternative Name) del certificado que no sea un Asset ya
conocido se agrega como Asset nuevo con `source = tls-san`. Es la **segunda fuente de
subdominios**, independiente de crt.sh: un certificado puede tener SANs que nunca
pasaron por logs de Certificate Transparency.

### Con handshakes adicionales

| Chequeo | Cómo lo revisa | Reporta |
|---|---|---|
| Versiones soportadas | Un handshake por versión, pinneado (`Min=Max` a TLS 1.0, 1.1, 1.2 y 1.3 por separado) para saber exactamente cuáles acepta | Acepta TLS 1.0 → `high`; acepta 1.1 pero no 1.0 → `medium`; sólo 1.2/1.3 → `info` con el inventario |
| Perfect Forward Secrecy | Un handshake ofreciendo **sólo** cifrados con intercambio RSA estático (`TLS_RSA_WITH_*`) | Si el servidor lo acepta → `medium`: comprometer la clave privada descifra todo el tráfico pasado capturado |
| Fingerprint TLS | 5 handshakes con combinaciones distintas de versión/cifras/ALPN, hasheados con SHA-256 | `info` — dato de correlación para identificar infraestructura compartida entre hosts |

**Sobre el fingerprint**: es un algoritmo propio inspirado en JARM, **no es JARM real** y
no se puede comparar contra el campo `ssl.jarm` de Shodan. Sirve para correlacionar hosts
entre sí dentro de la misma herramienta.

---

## 5. Tecnología, WAF y CVEs — `tech` (activo)

### Fingerprint de tecnología (sin requests adicionales)

Contra un dataset embebido en el binario
([`configs/technologies.json`](../configs/technologies.json)), que matchea por patrones
de HTML, headers, `<meta generator>`, cookies y título. Cada match es `info`.

Cubre 22 tecnologías: WordPress, Joomla, Drupal, Shopify, Magento, Wix, Squarespace,
Ghost, React, Vue.js, Angular, Next.js, jQuery, Bootstrap, Google Analytics, nginx,
Apache, Microsoft IIS, PHP, Express, Cloudflare y Varnish.

Es *best-effort*, no exhaustivo: es un dataset propio y acotado, no un port completo de
Wappalyzer.

### Detección de WAF/CDN (sin requests adicionales)

Antes de que se interpreten los headers y el HTML como si fueran los del sitio real, se
verifica si en realidad es una página de bloqueo o challenge. Firmas cubiertas:
Cloudflare (título "Just a moment", cookie `__cf_chl_*`, header `cf-mitigated`), Akamai,
PerimeterX, DataDome, Imperva/Incapsula y Sucuri.

Reporta `info` con el texto "la respuesta parece ser challenge/bloqueo de X, no el
origen". **No suprime el resto de los chequeos** — es una advertencia para quien lee el
reporte: los headers ausentes pueden ser los del WAF, no los del sitio real.

### Proxy HTTP expuesto (sin requests adicionales)

Busca en el header `Server` firmas de software de proxy: `haproxy`, `squid`, `tinyproxy`,
`3proxy`, `wingate`, `ccproxy`, `polipo`. Si matchea → `medium`: un proxy expuesto puede
reenviar tráfico hacia destinos internos.

### CVEs de la versión del CMS (con una request adicional)

Si el `<meta generator>` tiene forma "Producto X.Y.Z" (ej. `WordPress 6.4.2`), se
consulta la **API pública de NVD** por `keywordSearch`. La severidad de la señal sigue al
CVSS máximo encontrado (`CRITICAL`/`HIGH` → `high`, `MEDIUM` → `medium`, resto → `low`),
y el detalle lista hasta 10 IDs de CVE más el total.

**Es explícitamente para revisión manual**: `keywordSearch` es búsqueda de texto libre,
no un match exacto de CPE. Puede traer CVEs de otro software que mencione las mismas
palabras. El título de la señal lo dice.

---

## 6. Rutas y archivos expuestos — `exposed_paths` (activo)

Prueba un set corto y fijo de rutas contra el mismo host y puerto que ya respondió,
siempre pinneado a la IP validada.

### Línea base contra falsos positivos

Antes de probar nada, se pide una ruta canario que casi seguro no existe
(`/tjscan-canario-de-ruta-inexistente-4f8c9a2e`). Si el servidor responde 200 a eso,
significa que responde 200 a *cualquier cosa* — típico de un WAF con página de bloqueo
genérica o un framework con "soft 404". Cualquier candidato posterior con el mismo status
y un tamaño de body parecido (tolerancia del 10 %, mínimo 32 bytes) se descarta, y se
emite una señal `info` diciendo cuántos candidatos se descartaron y por qué.

### Validación por firma de contenido

Además, cada respuesta 200 se valida contra la firma esperada del archivo. Un `/.env` que
no tenga al menos una línea `CLAVE=VALOR` no se reporta. También se descarta cualquier
body que contenga frases típicas de bloqueo (`access denied`, `forbidden`, `blocked`,
`activity detected`, `cloudflare`…).

| Ruta | Cómo se valida |
|---|---|
| `/.env`, `.env.bak`, `.env.old`, `.env.local`, `.env.example`, `.env.dist` | Regex de línea `CLAVE=VALOR` |
| `/.git/config` | Contiene `[core]` o `repositoryformatversion` |
| `/.git/HEAD` | Contiene `ref: refs/heads/` o un hash de 40 hex |
| `/.git/index` | Magic bytes `DIRC` |
| `/.DS_Store` | Contiene `bud1` o los magic bytes correspondientes |
| `/backup.zip`, `.tar.gz`, `.rar`, `.7z` | Magic bytes del formato (`PK\x03\x04`, `\x1f\x8b`, `Rar!`, `7z\xbc\xaf`) |
| `/backup.sql`, `/database.sql`, `/db.sql`, `/dump.sql`, `/mysql.sql`, `/data.sql` | Contiene comentarios SQL o `create table` / `insert into` / `drop table` |
| `/wp-config.php.bak/.old/.txt/~`, `/config.php.*`, `/database.php.*` | Tiene marca `<?php` **y** patrones de credenciales (`DB_PASSWORD`, `mysql_connect`, `define(`…) |
| `/phpinfo.php`, `/info.php` | Contiene `PHP Version` o `phpinfo()` |
| `/phpmyadmin/` | Contiene `phpMyAdmin` o `PMA_` |
| `/adminer.php` | Contiene `Adminer` |
| `/.secrets`, `/secrets.json`, `/site.bak` | No debe ser HTML |

Todas estas reportan `high`.

### Rutas informativas

| Ruta | Reporta |
|---|---|
| `/.well-known/security.txt` | `info` — es buena práctica que exista |
| `/robots.txt`, `/sitemap.xml` | `info`, y marcadas como pasivas: son archivos que el sitio publica a propósito |
| Rutas sensibles listadas en `Disallow` del `robots.txt` | `low` — busca 14 fragmentos: `admin`, `backup`, `config`, `database`, `db`, `.git`, `.env`, `private`, `secret`, `staging`, `test`, `internal`, `phpmyadmin`, `wp-admin`. **No visita esas rutas**, sólo señala cuáles vale la pena mirar a mano |

### Listado de directorio

Sobre cualquier body ya descargado (la raíz y cada ruta visitada), busca `Index of /`,
`<title>Index of` o `Directory listing for`. Si matchea → `high`.

---

## 7. Almacenamiento en la nube — `storage` (activo)

Toma el nombre de **organización que trajo el WHOIS**, lo sanitiza (minúsculas, sólo
alfanumérico y guiones) y genera 7 candidatos de nombre de bucket:

```
{nombre}   {nombre}-backup   {nombre}-dev   {nombre}-static
{nombre}-assets   {nombre}-media   www-{nombre}
```

Cada candidato se prueba contra cuatro proveedores:

| Proveedor | URL probada |
|---|---|
| Amazon S3 | `https://{bucket}.s3.amazonaws.com` |
| Azure Blob Storage | `https://{bucket}.blob.core.windows.net/?restype=container&comp=list` |
| Google Cloud Storage | `https://storage.googleapis.com/{bucket}` |
| DigitalOcean Spaces | `https://{bucket}.{region}.digitaloceanspaces.com` — se prueban 6 regiones: `nyc3`, `ams3`, `sfo3`, `sgp1`, `fra1`, `syd1` |

Se considera expuesto sólo si la respuesta es 200 **y** el body contiene el elemento raíz
del listado XML (`ListBucketResult` en S3/GCS/DO, `EnumerationResults` en Azure). Si lo
es, se parsea el XML y se extraen hasta **500 archivos** con su ruta, fecha de
modificación y tamaño legible. Severidad `high`.

**Nota de alcance**: esto golpea infraestructura de AWS/Azure/GCP/DO, no del objetivo.
Igual queda bajo la puerta de autorización, por consistencia y porque intentar acceder a
un bucket ajeno tiene sus propias condiciones de uso frente al proveedor cloud.

**Si no hay WHOIS con campo de organización, este chequeo no corre.**

---

## 8. Puertos sensibles expuestos — `exposed_ports` (activo)

Un puerto que pasó el pre-filtro TCP pero **no** respondió como servidor HTTP se evalúa
contra esta lista. Si está, se reporta como `high` sin necesitar ningún hallazgo
adicional: un servicio de administración remota o una base de datos alcanzable desde
internet ya es una exposición grave en sí misma.

| Puerto | Servicio | Puerto | Servicio |
|---|---|---|---|
| 21 | FTP | 3306 | MySQL |
| 22 | SSH | 3389 | RDP |
| 23 | Telnet | 5432 | PostgreSQL |
| 161 | SNMP | 5900 | VNC |
| 389 | LDAP | 6379 | Redis |
| 445 | SMB | 9200 | Elasticsearch |
| 1433 | MSSQL | 27017 | MongoDB |
| 1521 | Oracle DB | 2049 | NFS |

SMTP, IMAP y POP3 se excluyen a propósito: son servicios de correo pensados para
exponerse públicamente.

---

## 9. Toma de subdominio — `subtakeover` (mixto)

### Parte pasiva

Consulta el CNAME de cada Asset con hostname y lo compara contra sufijos de servicios
conocidos por permitir la toma cuando el nombre de destino no está reclamado:

`github.io`, `herokuapp.com`, `azurewebsites.net`, `trafficmanager.net`, `cloudapp.net`,
`s3.amazonaws.com`, `s3-website`, `fastly.net`, `elasticbeanstalk.com`, `wordpress.com`.

Si matchea, reporta `info`: **candidato sin confirmar**.

### Parte activa

Un único `GET` adicional que busca la página de "este nombre no está reclamado" del
servicio en cuestión (por ejemplo `There isn't a GitHub Pages site here` para GitHub
Pages, `NoSuchBucket` para S3, `Fastly error: unknown domain`). Si aparece esa firma, se
reporta `high`: toma de subdominio confirmada.

Es uno de los hallazgos de mayor severidad posibles: significa que cualquiera puede
reclamar ese hostname y servir contenido propio bajo el dominio de la organización.

Los servicios sin una firma pública confiable (Azure Web Apps, Traffic Manager, Cloud
Service, Elastic Beanstalk) no se confirman con un request: quedan sólo como candidato.

---

## 10. Dominios similares — `typosquat` (pasivo, sólo dominios)

Genera variantes del dominio con las técnicas clásicas de typosquatting, implementadas a
mano (sin librería externa):

| Técnica | Ejemplo sobre `example.com` |
|---|---|
| Omisión de un carácter | `exmple.com` |
| Sustitución por tecla adyacente en QWERTY | `wxample.com` |
| Transposición de dos caracteres | `exapmle.com` |
| Inserción de un carácter (a–z) | `exsample.com` |
| Homóglifos: `rn`↔`m`, `l`↔`1`, `0`↔`o` | `examp1e.com` |
| Cambio de TLD: `com`, `net`, `org`, `info`, `biz`, `io` | `example.net` |

Cada variante se **resuelve por DNS** (hasta 10 en paralelo). A las variantes de un
dominio largo esto puede dar varios cientos de consultas.

| Resultado | Reporta |
|---|---|
| La variante resuelve a una IP | `medium` |
| Además, el WHOIS/RDAP dice que se registró hace menos de 30 días | `high` — señal mucho más fuerte de campaña de phishing activa |

**Nunca se le hace un request HTTP a una variante.** Sería tráfico contra infraestructura
de un tercero potencialmente no relacionado, y no autorizado por el usuario.

---

## 11. Documentos y secretos indexados — `dorking` (pasivo, todo opcional)

No hay scraping de Google: se usan APIs oficiales, todas opcionales. Sin ninguna key
configurada, el chequeo se omite en silencio y el resto de la corrida sigue igual.

| Backend | Dorks que ejecuta |
|---|---|
| Google Programmable Search (CSE) | `site:{dominio} filetype:(pdf\|xls\|xlsx\|sql\|env\|log)`<br>`site:{dominio} intext:("password" OR "api_key" OR "secret_key")`<br>`site:{dominio} inurl:(admin\|wp-admin\|login\|panel\|phpmyadmin)` |
| Brave Search | Los mismos 3 dorks |
| GitHub Code Search | `"{dominio}" AND (apikey OR secret OR password OR token)` |

Cada resultado devuelto genera una señal `medium` con la URL, el dork usado y qué backend
lo encontró.

Severidad `medium` y no más alta a propósito: que el buscador lo tenga indexado no
confirma que el recurso siga accesible ahora mismo. Confirmarlo sería un request propio,
o sea fase activa.

**DuckDuckGo queda fuera** y no es por falta de tiempo: su única API pública es de
"Instant Answer", no da resultados indexados ni soporta `site:`/`filetype:`. No existe la
API que haría falta.

---

## 12. Inteligencia de amenazas — `threat_intel` (pasivo)

Cruza lo ya recolectado contra catálogos y feeds públicos. Todo match es `high`.

| Fuente | Cómo lo consulta | Qué cruza | Key |
|---|---|---|---|
| **CISA KEV** | Descarga el catálogo completo, una vez por corrida | Los CVE que Shodan ya trajo para cada Asset. Un CVE en KEV está confirmado como **explotado activamente en el mundo real**, no sólo teóricamente | No |
| **Feodo Tracker** (abuse.ch) | Descarga el blocklist completo, una vez por corrida | La IP de cada Asset contra IPs de C2 de botnets bancarias | No |
| **ThreatFox** (abuse.ch) | Consulta por IOC puntual, una por Asset (IP y hostname) | IPs y dominios de campañas de malware conocidas | Sí, gratuita |
| **URLhaus** (abuse.ch) | Consulta por host, una por Asset | URLs de distribución de malware alojadas en ese host | Sí, gratuita |

Cada fuente es independiente: si una se cae, las otras siguen.

`threat_intel` corre después de los providers justamente porque el cruce con KEV depende
de que Shodan ya haya traído los CVE.

---

## 13. Credenciales filtradas — `breach` (pasivo, vía providers)

No es una categoría seleccionable con `--checks`: la generan los providers.

| Fuente | Qué reporta |
|---|---|
| **Dehashed** | "N credenciales filtradas encontradas" para el dominio → `high` |
| **HIBP** | "N de M emails con brechas conocidas" → `high`. Los emails son los que **Hunter.io** encontró en la misma corrida — sin Hunter.io, HIBP no tiene qué consultar |

---

## Lo que está explícitamente fuera de alcance

Para que no haya sorpresas cuando alguien pregunte "¿y esto lo revisa?":

- Análisis completo de cifrado TLS al estilo `testssl.sh` o SSL Labs (catálogo de cifras,
  vulnerabilidades históricas de TLS).
- Fuerza bruta de selectores DKIM más allá de la lista corta.
- Verificación de open relay de correo — es activo, intrusivo contra infraestructura de
  correo de terceros, y con más riesgo legal/operacional que el resto.
- Descargar el contenido de las variantes de typosquatting para compararlas con el sitio
  real y confirmar phishing activo.
- Cruzar el fingerprint TLS contra listas públicas de huellas de C2 conocidos.
- Dorks arbitrarios definidos por el usuario: el set es corto y fijo, para que la
  herramienta no se convierta en un generador genérico de queries.
