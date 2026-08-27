# Inventario de archivos

## Scanners "principales" (variantes duplicadas)

Hay **6 scripts distintos** que cada uno reimplementa: detección de redes, extracción de título
HTML, bucle de escaneo async y resumen final. Son el núcleo del problema de mantenibilidad.

| Archivo | Líneas | Estado | Descripción |
|---|---|---|---|
| `web-locals.py` | 876 | 🔴 **ROTO** (`SyntaxError`) | El "principal": el que documentan README, `compilar.bat` y `WebLocalsScanner.spec`. Detecta subredes vía socket + tabla ARP + `ipconfig`, menú interactivo de 4 modos (rápido/normal/desarrollo/exhaustivo), guarda `.txt`. |
| `web-locals-corrupted.py` | 876 | 🔴 **ROTO** (idéntico byte a byte a `web-locals.py`, incl. el mismo bug) | Pese al nombre, no es "la versión corrupta de respaldo": es un duplicado exacto, ambos están igual de rotos. Candidato a eliminar. |
| `universal-scanner.py` | 458 | ✅ Compila | Detecta TODAS las interfaces vía `ipconfig /all`, genera variaciones de redes vecinas (10.x, 172.16-31.x), modo "inteligente" que limita IPs muestreadas por red. Guarda `.txt` agrupado por host. |
| `universal-scanner-csv.py` | 432 | ✅ Compila | Igual que el anterior pero con guardado CSV **continuo** (una fila por hallazgo, flush inmediato) y manejo de señales (`SIGINT`/`SIGTERM`) para no perder datos al cortar con Ctrl+C. Es el target de `WebScanner-Universal-CSV(-v2).spec`; la v2 embebe `redes.txt` como dato del binario. |
| `csv-scanner.py` | 489 | ✅ Compila | Variante más "defensiva": detecta redes por interfaces + ARP + `redes.txt`, procesa IPs en lotes de 5 para no saturar, limita a 50 IPs por red, guarda CSV. Sin menú de modos (usa una sola lista fija de puertos). |
| `pivoting-scanner.py` | 510 | ✅ Compila | Pensado para redes segmentadas: prioriza redes según cantidad de dispositivos vistos en ARP, detecta gateways (`.1`/`.254`), permite agregar redes manualmente en runtime, 3 niveles de alcance (inteligente/completo/personalizado). |

## Scripts informativos (no escanean, solo documentan/imprimen)

| Archivo | Líneas | Descripción |
|---|---|---|
| `mostrar_puertos.py` | 153 | Imprime por consola la configuración de puertos (rápido/normal/exhaustivo) con estadísticas. Mantiene **su propia copia** de `COMMON_PORTS`/`EXTENDED_PORTS`/`CUSTOM_PORTS`, ya divergente de las otras 5 copias. |
| `mostrar_rangos.py` | 114 | Imprime los rangos de puertos "inteligentes" (ej. 9440-9450 para Fortinet) con su justificación. Otra copia independiente de `CUSTOM_PORT_RANGES`. |
| `resumen_final.py` | 91 | Imprime un resumen tipo "changelog" de la implementación por rangos. Es documentación ejecutable, no hace red. |
| `resumen_proyecto.py` | 70 | Imprime un resumen ejecutivo del proyecto (checklist de requisitos cumplidos). Tampoco hace red. |
| `verificar_puertos.py` | 93 | Verifica (con `assert`-like prints, no test real) que puertos específicos (5555, 6666, 8447, 8449) estén en `ALL_PORTS`. Cuarta copia de las listas de puertos. |
| `verificar_rangos.py` | 100 | Verifica que puertos mencionados (9445, 5445, 4888, 8080) caigan dentro de algún rango de `CUSTOM_PORT_RANGES`. Quinta copia de los rangos. |

## Scripts de prueba manual (nombrados `test_*` / `test-*` pero **no son tests automatizados**)

Ninguno usa `pytest`/`unittest`, no hay `assert`, y varios están escritos ad-hoc contra una IP o
red real de una sesión de depuración concreta (evidencia de que el proyecto se construyó
iterando contra la red del propio autor).

| Archivo | Líneas | Descripción |
|---|---|---|
| `test_dependencies.py` | 71 | Verifica que `aiohttp` y módulos estándar estén instalados; imprime OK/ERROR. Es el único con `sys.exit(0/1)`, o sea el único apto para un pipeline de CI tal cual está. |
| `test_network_discovery.py` | 424 | Herramienta de reconocimiento avanzada standalone: lee tabla de rutas (`route print`/`ip route`), tabla ARP, prueba gateways en 9 puertos típicos de administración, genera redes candidatas para pivoting. Es más una *herramienta* que un test. |
| `test_networks.py` | 168 | Debug verboso de la detección de subredes (imprime cada paso: hostname, IP, salida cruda de `ipconfig`) y verifica a mano si `192.168.1.1` cae en alguna red detectada. |
| `test_scan.py` | 46 | Escaneo mínimo contra `127.0.0.1` en 5 puertos. |
| `test_subnets.py` | 127 | Subconjunto de la lógica de detección de subredes de `web-locals.py`, para aislar ese código y depurarlo. |
| `test-csv-quick.py` | 178 | **Hardcodea `RED_OBJETIVO = "10.0.100.0/24"`** — un ataque dirigido a una red real específica, con IPs candidatas manuales (`.1, .10-.15, .20, .100`). Claramente un script ad-hoc de una sesión de trabajo real, no una prueba genérica. |
| `test-ip-specific.py` | 90 | Igual, pero contra **una IP específica hardcodeada** `10.0.100.13`. |
| `debug_router.py` | 82 | Prueba puntual contra el router (`192.168.1.1`) y localhost en 6 combinaciones IP:puerto fijas. |

## Compilación / empaquetado

| Archivo | Estado | Descripción |
|---|---|---|
| `compilar.bat` | ✅ Funcional pero compila un script roto | Instala deps + PyInstaller, compila `web-locals.py` a `WebLocalsScanner.exe` con `--onefile --noconsole`. |
| `compilar_mejorado.bat` | 🔴 **ROTO** | Ver hallazgo #2 en `04-hallazgos-y-bugs.md`: tiene el mismo patrón de corrupción por texto duplicado que `web-locals.py`, en la línea 4-19. No se puede ejecutar tal cual. |
| `WebLocalsScanner.spec` | ✅ | Target `web-locals.py`, sin datos extra. |
| `WebScanner-Universal-CSV.spec` | ✅ | Target `universal-scanner-csv.py`, sin datos extra. |
| `WebScanner-Universal-CSV-v2.spec` | ✅ | Igual, pero embebe `redes.txt` (`datas=[('redes.txt', '.')]`) dentro del binario. |
| `requirements.txt` | ✅ | Una sola línea: `aiohttp`. |

## Configuración y datos

| Archivo | Descripción |
|---|---|
| `redes.txt` | Lista de redes CIDR personalizadas (formato `IP/MASK`, comentarios con `#`) que `csv-scanner.py`/`universal-scanner-csv.py` combinan con la detección automática. Incluye redes de ejemplo ("Netics", VPN, laboratorio) — parecen redes reales de un cliente/entorno de trabajo, no placeholders genéricos. |
| `*.csv`, `*.txt` (resultados) | Salidas de ejecuciones reales pasadas (ej. `web_locals_scan_20251005_143602.txt` muestra un router Movistar real en `192.168.1.1`). Son evidencia/histórico, no deberían versionarse (contienen datos de red reales). |

## Artefactos generados (no tocar / no versionar)

- `__pycache__/` — bytecode cacheado de Python.
- `build/` — carpeta de trabajo intermedia de PyInstaller (contiene `.toc`, `xref-*.html`; se regenera en cada compilación).
- `dist/` — paquete de distribución ya compilado, con 3 ejecutables de ~11.5 MB cada uno (`WebLocalsScanner.exe`, `WebScanner-Universal-CSV.exe`, `WebScanner-Universal-CSV-v2.exe`) más wrappers `.bat`, `README.md`/`README-v2.md` e instrucciones para el usuario final. Es la única evidencia de que el proyecto alguna vez funcionó de punta a punta.

## Documentación

| Archivo | Estado |
|---|---|
| `README.md` | Actualizado (título ya dice "Tea Junting Scanner"), pero describe modos de puertos (30/1200+/1500+) que no coinciden exactamente con ninguna de las 6 variantes reales — es documentación "aspiracional" mezclada entre varias versiones del proyecto. |
| `PROYECTO_COMPLETO.md` | Desactualizado: cita "58 puertos" y "345 puertos", cifras de una iteración anterior a los rangos inteligentes que hoy dan ~30 y ~1500+. |
