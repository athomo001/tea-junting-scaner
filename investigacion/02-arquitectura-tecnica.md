# Arquitectura técnica

Todas las variantes comparten el mismo esqueleto de 4 fases. Esto es lo importante para
entender el proyecto sin leer las ~2900 líneas de las 6 variantes una por una.

## Fase 1 — Descubrimiento de redes locales

Ninguna variante usa una librería de red (`netifaces`, `psutil`) — todas invocan binarios del
sistema operativo y **parsean su salida de texto con regex**:

| Método | Comando invocado | Usado en |
|---|---|---|
| Socket | `socket.gethostname()` + `socket.gethostbyname()` → asume `/24` | `web-locals.py`, `test_subnets.py`, `test_networks.py` |
| ARP | `arp -a` (Windows/Linux, regex distinta por SO) | `web-locals.py`, `pivoting-scanner.py`, `test_network_discovery.py`, `csv-scanner.py` |
| Interfaces completas | `ipconfig /all` (Windows) / `ip addr show` (Linux) | `universal-scanner.py`, `universal-scanner-csv.py`, `csv-scanner.py` |
| Tabla de rutas | `route print` (Windows) / `ip route` (Linux) | `test_network_discovery.py`, `csv-scanner.py` (parcial) |
| Fallback fijo | Lista hardcodeada (`192.168.1.0/24`, `192.168.0.0/24`, etc.) | Todas, si los métodos anteriores no devuelven nada |

**Punto frágil compartido**: el parseo de `ipconfig` busca literalmente las cadenas en español
`'Dirección IPv4'` y `'Máscara de subred'` (además de las versiones en inglés). Si el Windows
del usuario está en otro idioma (portugués, francés, alemán...), la detección por `ipconfig`
falla silenciosamente y cae al fallback de redes fijas — que puede no incluir la red real del
usuario. Ver hallazgo #3.

Varias variantes (`universal-scanner.py`, `pivoting-scanner.py`, `test_network_discovery.py`)
además **generan redes candidatas por inferencia**: a partir de una IP/red confirmada, prueban
variaciones del tercer octeto (±1, ±2) o rangos típicos de VPN/Docker/VirtualBox
(`172.17.0.0/24`, `192.168.56.0/24`, `10.8.0.0/24`...). Esto amplía el radio de escaneo más allá
de lo que el usuario configuró explícitamente — ver la nota de alcance/autorización en
`04-hallazgos-y-bugs.md`.

## Fase 2 — Definición de puertos a escanear

Cada variante mantiene **su propia copia** (con pequeñas discrepancias) de listas de puertos:

- `COMMON_PORTS` (8): `80, 443, 8080, 8443, 8000, 9000, 3000, 5000`
- `EXTENDED_PORTS` (~30-58 según la copia): variantes de desarrollo/Docker/empresariales.
- `CUSTOM_PORT_RANGES`: ~27 tuplas `(inicio, fin)` que cubren de 1000 a 15100, con la
  justificación explícita de que "si el puerto preferido está ocupado, el desarrollador usa el
  consecutivo" (ej. rango 9440-9450 para servicios tipo Fortinet VPN, 4880-4890 y 5440-5450 para
  puertos personalizados mencionados por el usuario original).
- Modo **exhaustivo**: unión de todo lo anterior, ~1500 puertos únicos.

Los modos de escaneo (`rapido`/`normal`/`desarrollo`/`exhaustivo`, o variantes con nombres
distintos según el script) son solo estos subconjuntos combinados.

## Fase 3 — Escaneo concurrente (asyncio + aiohttp)

El patrón es idéntico en las 6 variantes:

1. Por cada `(IP, puerto)` se construye una URL (`https://` si el puerto está en una lista de
   puertos "típicamente TLS" como `443, 8443, 9443...`, si no `http://`).
2. Se hace un `session.get(url, timeout=..., allow_redirects=True)` con un `asyncio.Semaphore`
   para limitar concurrencia (valores vistos: 15, 25, 30, 50 según el script).
3. Si responde, se lee el body, se extrae `<title>` con regex, se leen headers `Server` y
   `Content-Type`.
4. Se imprime el resultado en tiempo real con emoji de estado (✅/⚠️/❌ según rango de status).
5. Cualquier excepción (timeout, conexión rechazada, TLS) se traga en silencio — es la técnica
   para no ensuciar la salida con miles de "puerto cerrado", pero también hace **imposible
   distinguir** "puerto cerrado" de "error real" sin instrumentación adicional.

**No hay pre-filtro de puertos abiertos.** Cada combinación IP:puerto paga el timeout completo de
conexión (2-3s) igual si el puerto está cerrado (normalmente un `connection refused` es
instantáneo, pero un puerto *filtrado* por firewall consume el timeout entero). Con la
concurrencia limitada a 25-50 y hasta 1500 puertos en modo exhaustivo, esto es lo que explica los
tiempos documentados en el propio README: ~90 minutos por subred `/24` en modo exhaustivo.

Configuración TLS: todas las variantes crean un `ssl.create_default_context()` y luego
**desactivan totalmente la verificación** (`check_hostname = False`, `verify_mode = CERT_NONE`).
Es una decisión razonable para un escáner de red interna con certificados autofirmados, pero no
está documentada como decisión explícita en ningún README.

## Fase 4 — Persistencia de resultados

Dos formatos, sin unificar:

- **Texto plano** (`web-locals.py`, `universal-scanner.py`, `pivoting-scanner.py`): un reporte
  con separadores `"="*80`, pensado para que un humano lo lea, no para parsear.
- **CSV continuo** (`csv-scanner.py`, `universal-scanner-csv.py`, `test-csv-quick.py`): abre el
  archivo al inicio, escribe fila por fila con `flush()` inmediato para no perder datos si el
  proceso muere o se interrumpe con Ctrl+C. Las columnas varían ligeramente entre variantes
  (algunas incluyen `Red`/`Response_Time`, otras no) — no hay un esquema común.

No existe salida JSON, ni base de datos, ni comparación entre ejecuciones (no hay forma de saber
qué cambió entre un escaneo y el siguiente sin abrir dos archivos y comparar a mano).

## Distribución

`PyInstaller --onefile` empaqueta el intérprete de Python + `aiohttp` + dependencias en un único
`.exe` de **~11.5 MB** por variante (hay 3 `.exe` distintos en `dist/`, ~35 MB en total para lo
que es, en esencia, el mismo escáner). El *cold start* de un onefile de PyInstaller además
implica descomprimir ese `.exe` a una carpeta temporal en cada ejecución, lo que añade
1-3 segundos de arranque antes de que el script empiece a correr.
