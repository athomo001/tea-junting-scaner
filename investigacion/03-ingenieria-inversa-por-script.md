# Ingeniería inversa por script

## `web-locals.py` (876 líneas) — el "oficial" según la documentación, pero roto

Estructura pensada (reconstruida leyendo alrededor de la corrupción):

- `COMMON_PORTS` (8), `EXTENDED_PORTS` (~30), `CUSTOM_PORT_RANGES` (27 rangos) → `ALL_PORTS`
  (~1500, unión de todo).
- `SCAN_MODES` = `{rapido, normal, exhaustivo, desarrollo, pivoting}`, cada uno mapea a una lista
  de puertos distinta. Nótese que `'pivoting'` está definido en el diccionario (línea 168) pero
  el menú interactivo de `main()` (líneas 759-788, la copia *no corrupta* al final del archivo)
  solo ofrece 4 opciones (rápido/normal/desarrollo/exhaustivo) — el modo pivoting quedó huérfano,
  inalcanzable desde el menú real.
- `obtener_dispositivos_arp()` / `generar_redes_desde_arp()`: arma redes candidatas a partir de
  la tabla ARP, con detección de gateways por el último octeto (`.1`/`.254`).
- `obtener_subredes_locales()`: combina socket → ARP → `ipconfig`/`ip route`/`ifconfig` → fallback
  fijo, imprimiendo cada paso.
- `probar_servicio_web()` / `escanear_subred()`: el núcleo de escaneo async ya descrito en
  `02-arquitectura-tecnica.md`. Aquí además se **prioriza el gateway** (IP `.1` de la subred) para
  que sus resultados aparezcan primero en el reporte.
- `guardar_resultados()` / `mostrar_resumen()`: reporte de texto plano con estadísticas por
  código de estado HTTP y por protocolo.
- `main()`: menú interactivo completo, con estimación de tiempo total antes de lanzar el escaneo
  (`total_combinaciones * TOTAL_TIMEOUT / 50 / 60` minutos) — un cálculo honesto que le avisa al
  usuario si el modo elegido va a tardar horas.

**El bug**: entre la definición de `COMMON_PORTS` (línea 27) y la función `generar_rango()`
(línea 74) hay un bloque de texto (líneas 29-73) que mezcla un comentario roto
(`# Función     print(f"\n🎯    print(...)`) con código real indentado a nivel de módulo — una
copia parcial y duplicada del menú de selección de modo que también existe correctamente al
final del archivo (líneas 759+). Es decir: el archivo tiene **dos copias del mismo menú**, una
íntegra al final y un fragmento corrupto/duplicado pegado accidentalmente en medio de la sección
de configuración de puertos. El resultado es `IndentationError: unexpected indent` en la línea 30
— el archivo no compila, confirmado con `python -m py_compile`.

## `web-locals-corrupted.py` (876 líneas)

Byte a byte idéntico a `web-locals.py` (`diff` no reporta ninguna diferencia). El nombre sugiere
que alguna vez fue "la copia de respaldo antes de corromperse", pero en el estado actual del
repositorio **ambas están igual de corruptas**. No aporta nada que no esté ya en `web-locals.py`.

## `universal-scanner.py` (458 líneas)

Variante orientada a "detectar todo sin importar el entorno":

- `obtener_todas_las_interfaces()`: parsea `ipconfig /all` completo (no solo `ipconfig` simple),
  detectando el nombre del adaptador, si está "desconectado" (`media disconnected`), y su(s)
  IP(s).
- `generar_redes_desde_interfaces()`: por cada IP encontrada en una interfaz activa, genera la
  red `/24` correspondiente, y además **variaciones especulativas**: para IPs `10.x.x.x` prueba
  el tercer octeto en pasos de 50 (0, 50, 100, 150, 200); para `172.16-31.x.x` prueba octetos
  `[0, 1, 10, 100, <el propio>]`. También añade una lista fija de redes típicas de túneles/VPN
  (Docker `172.17/18.0.0/24`, VirtualBox `192.168.56/99.0.0/24`).
- Menú de 3 modos: Rápido (11 puertos), Completo (35 puertos), **Inteligente** (por defecto):
  limita el muestreo a `max_ips_por_red=30` IPs por red, priorizando gateway/IPs redondas
  (`.1, .2, .10-.15, .20, .50, .100, .200, .254`) y rellenando el resto al azar
  (`random.shuffle`) — un intento razonable de cubrir redes grandes sin escanear las 254 IPs.
- Guarda resultados en `.txt` agrupados por host (no por orden de descubrimiento).

## `universal-scanner-csv.py` (432 líneas)

Es `universal-scanner.py` + persistencia CSV inmediata + manejo de señales:

- Registra `signal.signal(SIGINT, manejar_señal)` y `SIGTERM` **al importar el módulo** (fuera de
  `main()`, líneas 123-124) para garantizar que un Ctrl+C cierre el CSV correctamente antes de
  salir — buena práctica, aunque hace que el módulo tenga efectos secundarios globales solo con
  importarlo.
- Es el script objetivo de `WebScanner-Universal-CSV-v2.spec`, que embebe `redes.txt` dentro del
  binario (`datas=[('redes.txt', '.')]`) — pero el código de `leer_redes_archivo()` (no presente
  en este script; ver `csv-scanner.py`) no está aquí, así que **el spec v2 embebe un archivo que
  este script en particular nunca lee** — la variante que sí lee `redes.txt` es `csv-scanner.py`,
  no `universal-scanner-csv.py`. Esto sugiere una confusión entre variantes al construir los specs.

## `csv-scanner.py` (489 líneas)

La variante más "productizada": combina detección por interfaces + ARP + **archivo de
configuración externo** (`redes.txt`, con auto-creación de un archivo de ejemplo si no existe,
función `crear_archivo_redes_ejemplo()`), y procesa las IPs de cada red **en lotes de 5**
(`batch_size = 5` en `escanear_red()`) en vez de lanzar todas las tareas de golpe — más lento
pero más gentil con routers domésticos/empresariales que pueden caerse con ráfagas grandes de
conexiones simultáneas. Limita cada red a 50 IPs. Es la única variante sin menú de modos: usa
siempre la misma lista fija `PUERTOS_SCAN` (~30 puertos).

## `pivoting-scanner.py` (510 líneas)

Pensado explícitamente para reconocimiento de red /pentesting interno con movimiento lateral:

- `generar_redes_desde_arp()` no solo agrupa por red, sino que **prioriza** cada red candidata
  por cantidad de dispositivos vistos + bonus si contiene un gateway conocido, y solo genera
  variaciones de octeto vecino para las **3 redes con mayor prioridad** (para no explotar
  combinatoriamente).
- El menú de `main()` tiene 3 niveles de alcance: Inteligente (solo redes confirmadas),
  Completo (confirmadas + candidatas) y **Personalizado**, que permite al usuario teclear redes
  adicionales a mano en tiempo real (`input("Red adicional (formato IP/CIDR): ")`) validando que
  sean privadas antes de aceptarlas.
- Es el único script que expone explícitamente el concepto "pivoting" en su UX (vs. las otras
  variantes que lo hacen implícitamente al adivinar redes vecinas sin decirlo).

## Scripts informativos (`mostrar_*`, `resumen_*`, `verificar_*`)

Los 6 scripts de este grupo no hacen ninguna llamada de red: son literalmente `print()` de
configuración/documentación con formato de consola. Sirven como "tests de humo" manuales de que
las listas de puertos/rangos están bien construidas (ej. `verificar_puertos.py` comprueba que
`5555, 6666, 8447, 8449` — puertos que el usuario original pidió explícitamente cubrir — estén en
`ALL_PORTS`). Cada uno mantiene su propia copia de las listas, ya divergentes entre sí (p. ej.
`EXTENDED_PORTS` en `mostrar_puertos.py` tiene 50 puertos; la de `web-locals.py` tiene 30).

## Scripts `test_*` / `test-*` (herramientas de depuración, no tests)

Ver el detalle de cada uno en `01-inventario-de-archivos.md`. El patrón común: son scripts que el
autor fue escribiendo *durante* el desarrollo para aislar un problema puntual (¿por qué no
detecta esta red?, ¿responde este router?, ¿esta IP específica tiene algo escuchando?) y que
luego quedaron en el repo tal cual, con IPs y redes reales hardcodeadas
(`test-csv-quick.py` → `10.0.100.0/24`; `test-ip-specific.py` → `10.0.100.13`;
`debug_router.py`/`test_networks.py` → `192.168.1.1`).
