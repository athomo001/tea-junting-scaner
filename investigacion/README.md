# Investigación e Ingeniería Inversa — Tea Junting Scanner

Fecha de la investigación: 2026-08-24

Este directorio contiene el análisis completo del proyecto tal como existía antes de cualquier
refactor. Es documentación de trabajo (no versionada, ver `.gitignore`), pensada como base para
el documento de mejoras (`PLAN-DE-MEJORAS.md`, en la raíz del proyecto).

> **Nota (2026-08-24)**: tras este análisis se decidió pivotar el proyecto — en vez de continuar
> con el escaneo de la LAN interna descrito abajo, `tjscan` pasa a ser una herramienta de threat
> hunting externo / attack surface management (dominio o IP → recon pasivo + OSINT + escaneo
> activo opcional). El detalle de ese diseño está en [`../spec/`](../spec/README.md); este
> directorio queda como referencia histórica de por qué se abandonó el enfoque original (motor de
> escaneo async, formato de resultados, bugs encontrados) y qué partes se reutilizan.

## Índice

1. [01-inventario-de-archivos.md](01-inventario-de-archivos.md) — Qué es cada archivo, tamaño, estado (funcional/roto/duplicado).
2. [02-arquitectura-tecnica.md](02-arquitectura-tecnica.md) — Cómo funciona el escaneo: detección de redes, concurrencia, puertos, timeouts, salida.
3. [03-ingenieria-inversa-por-script.md](03-ingenieria-inversa-por-script.md) — Desglose módulo por módulo de los 6 "scanners" y los scripts auxiliares.
4. [04-hallazgos-y-bugs.md](04-hallazgos-y-bugs.md) — Bugs confirmados, duplicación de código, fragilidad, y consideraciones de seguridad/alcance.

## Resumen de una línea

**Qué es**: una herramienta de descubrimiento de servicios web en redes locales (auditoría de
seguridad interna / shadow IT), escrita en Python + `aiohttp`, distribuida como `.exe` standalone
vía PyInstaller para entornos Windows corporativos sin Python instalado.

**Estado real**: el proyecto funciona conceptualmente y el enfoque técnico (async I/O para
escaneo concurrente) es correcto, pero ha acumulado ~6 variantes de "scanner principal" con
lógica duplicada, y el script que la documentación señala como principal (`web-locals.py`) **no
compila** — tiene un error de sintaxis por una corrupción de texto (ver hallazgo #1 en
`04-hallazgos-y-bugs.md`). El binario ya compilado en `dist/WebLocalsScanner.exe` probablemente
sigue funcionando porque se generó antes de que el `.py` se corrompiera.
