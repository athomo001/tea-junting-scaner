# Hallazgos y bugs

Ordenados por severidad/urgencia.

## 🔴 Crítico

### 1. `web-locals.py` (el script "oficial") no compila

Confirmado con `python -m py_compile web-locals.py`:

```
IndentationError: unexpected indent (web-locals.py, line 30)
```

Causa: entre las líneas 29 y 73 hay un fragmento de texto corrupto — mitad comentario roto,
mitad copia parcial y duplicada del menú de selección de modo de escaneo — pegado en medio de la
sección de configuración de puertos, con indentación de nivel de función pero fuera de cualquier
función. El menú completo y correcto sigue existiendo íntegro más abajo, en `main()` (línea 759
en adelante). Es decir, el archivo tiene el menú **duplicado**: una copia rota intercalada y una
copia buena al final.

**Impacto**: cualquiera que clone el repo y ejecute `python web-locals.py` (tal como indica el
propio `README.md`) obtiene un `SyntaxError` inmediato. `compilar.bat` también fallaría al
intentar compilar este archivo con PyInstaller. El único artefacto que probablemente **sí
funciona** es el binario ya compilado en `dist/WebLocalsScanner.exe`, presumiblemente generado
antes de que esta corrupción ocurriera (o generado a partir de una copia de trabajo distinta que
nunca se guardó).

`web-locals-corrupted.py` tiene exactamente el mismo problema (es un duplicado byte a byte).

### 2. `compilar_mejorado.bat` está corrupto con el mismo patrón

Línea 4 en adelante:

```bat
e# Compilar con PyInstaller
pyinstaller ^
    --onefile ^
    ...
    web-locals.py==============================
echo   Tea Junting Scanner - Compilador
```

Un bloque de comando `pyinstaller` (incompleto, sin `--distpath`/`--workpath`) quedó pegado
encima del encabezado del script, y su última línea se fusionó con una línea de separadores
(`====`) del banner. Al ejecutarse: `e#` se interpretaría como un comando inexistente, y el
bloque `pyinstaller ^ ... web-locals.py====...` formaría una única invocación con un argumento de
archivo inválido. El script seguiría después con su propio banner y lógica correcta (líneas
20+), pero el bloque inicial roto probablemente aborta antes de llegar ahí según cómo maneje
`cmd.exe` el error del primer comando.

**Ambos hallazgos (#1 y #2) comparten el mismo patrón de corrupción** (un fragmento de contenido
previo pegado/duplicado en medio de contenido nuevo, cortando una línea a la mitad) — muy
probablemente ocurrieron durante una misma sesión de edición con alguna herramienta que hizo un
reemplazo de texto mal delimitado. Vale la pena revisar si hay backups o historial (no hay `.git`
en este proyecto) antes de decidir si reconstruir manualmente o reescribir desde cero.

## 🟠 Importante

### 3. Duplicación masiva de lógica y de listas de puertos

6 "scanners principales" reimplementan cada uno: detección de redes, extracción de `<title>`
HTML, bucle de escaneo async, y guardado de resultados — con variaciones menores que ya han
divergido (mismo puerto, distinto valor en distintos archivos). Además, `COMMON_PORTS`/
`EXTENDED_PORTS`/`CUSTOM_PORT_RANGES` existen **por separado en al menos 8 archivos**
(`web-locals.py`, `mostrar_puertos.py`, `mostrar_rangos.py`, `verificar_puertos.py`,
`verificar_rangos.py`, `universal-scanner.py`, `pivoting-scanner.py`, `csv-scanner.py`), cada uno
con conteos ligeramente distintos. Cambiar un puerto obliga a tocar hasta 8 archivos, y ya no hay
forma de saber cuál es "la fuente de verdad".

### 4. Detección de red frágil y dependiente del idioma del sistema

El parseo de `ipconfig` busca literalmente las cadenas `'Dirección IPv4'` / `'Máscara de subred'`
(español) o `'IPv4 Address'` / `'Subnet Mask'` (inglés). En un Windows en portugués, francés,
alemán, etc., ninguna coincide, la detección falla en silencio y el scanner cae al fallback de
redes fijas (`192.168.1.0/24`, `192.168.0.0/24`...) — que puede no incluir la red real del
usuario, dando una falsa sensación de "no se encontró nada" sin ningún error visible.

### 5. Sin pre-filtro de puertos abiertos → escaneo mucho más lento de lo necesario

Cada combinación IP:puerto hace un `session.get()` HTTP completo con el timeout íntegro (2-8s
según variante), incluso para puertos filtrados por firewall que nunca van a responder. No hay
un connect-scan rápido previo (ej. `asyncio.open_connection` con timeout de 200-300ms) que filtre
puertos cerrados/filtrados antes de gastar el timeout largo + el overhead de HTTP solo en los que
sí están abiertos. Esto es la causa directa de los ~90 minutos por `/24` en modo exhaustivo que
documenta el propio README.

### 6. Sin pruebas automatizadas reales

Los 8 archivos `test_*`/`test-*` no son tests: no usan `pytest`/`unittest`, no tienen `assert`,
y la mayoría son scripts de depuración puntual con IPs/redes reales hardcodeadas
(`10.0.100.0/24`, `10.0.100.13`, `192.168.1.1`). El único con un contrato mínimo de test
(`sys.exit(0)`/`sys.exit(1)`) es `test_dependencies.py`, y solo verifica que las dependencias
estén instaladas, no que el scanner funcione.

### 7. UX 100% interactiva — imposible de automatizar

Todas las variantes usan `input()` para elegir modo/alcance/redes. No hay parseo de argumentos
(`argparse`) ni variables de entorno. Esto hace imposible programar el scanner en una tarea
programada, un pipeline de CI, o un cron job sin trucos frágiles (redirigir stdin con las
respuestas precalculadas).

## 🟡 A tener en cuenta

### 8. Verificación TLS deshabilitada globalmente, sin documentarlo como decisión

Todas las variantes hacen `ssl_context.check_hostname = False` y `verify_mode = ssl.CERT_NONE`.
Es razonable para escanear certificados autofirmados en red interna, pero no está mencionado en
ningún README como una decisión de diseño explícita — alguien que reutilice este código para otro
propósito podría no darse cuenta de que está desactivando la verificación TLS por completo.

### 9. El escaneo se autoexpande más allá de lo que el usuario pidió explícitamente

`universal-scanner.py`, `pivoting-scanner.py` y `test_network_discovery.py` generan y escanean
**redes candidatas inferidas** (variaciones de octeto vecino, rangos típicos de VPN/Docker) sin
pedir confirmación explícita antes de incluirlas en el escaneo real (`pivoting-scanner.py` sí
pide confirmación de alcance, pero solo en el modo "Personalizado"). Para una herramienta cuyo
caso de uso declarado es auditoría de seguridad interna, es buena práctica que escanear una red
no listada explícitamente por el usuario/operador requiera un paso de confirmación explícito,
para evitar tocar segmentos fuera del alcance autorizado del test.

### 10. Datos potencialmente sensibles sueltos en el repo

- `redes.txt` contiene rangos con un comentario `"Red personalizada para Netics"` — un nombre que
  parece un cliente/entorno real, no un placeholder.
- Varios `test-*.py` hardcodean `10.0.100.0/24` / `10.0.100.13` — rango interno real de alguna
  sesión de trabajo.
- Hay 9 archivos de resultados de escaneos reales sueltos en la raíz (`*.csv`, `*.txt`,
  `web_locals_scan_*.txt`) con hallazgos reales (ej. un router Movistar en `192.168.1.1`).

Ninguno es alarmante por sí solo, pero si este repositorio se llega a compartir o subir a un
remoto público, vale la pena limpiar estos datos y moverlos fuera del árbol versionado.

### 11. Empaquetado pesado para lo que hace

3 binarios PyInstaller `--onefile` de ~11.5 MB cada uno (~35 MB en `dist/` en total) para lo que
es, en esencia, un script async de un puñado de cientos de líneas. El *cold start* de un onefile
de PyInstaller descomprime el runtime completo a una carpeta temporal en cada arranque
(1-3s extra antes de que corra una sola línea de la lógica real).

### 12. `requirements.txt` sin versión fijada

Una sola línea, `aiohttp`, sin pin de versión ni lockfile. Una actualización mayor de `aiohttp`
podría romper el build sin previo aviso.
