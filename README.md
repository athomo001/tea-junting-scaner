# 🍵 Tea Junting Scaner

> Herramienta profesional de **Threat Hunting Externo** y **Attack Surface Management** (Gestión de la Superficie de Ataque).
<a href="https://www.buymeacoffee.com/athomo"><img src="https://img.buymeacoffee.com/button-api/?text=Comprame%20un%20cafecito&emoji=&slug=athomo&button_colour=FFDD00&font_colour=000000&font_family=Cookie&outline_colour=000000&coffee_colour=ffffff" /></a>

`Tea Junting Scaner` es un escáner modular escrito en Go diseñado para recolectar información, identificar activos expuestos y auditar la seguridad perimetral de un dominio o dirección IP. Realiza análisis pasivos mediante OSINT y, bajo autorización explícitamente concedida, escaneos activos sobre la red y puertos del objetivo.

**¿Qué revisa exactamente y cómo?** Está todo documentado en [`docs/`](docs/README.md):

* [`docs/01-que-hace.md`](docs/01-que-hace.md) — qué es, qué no es, y el paso a paso de una corrida.
* [`docs/02-que-revisa.md`](docs/02-que-revisa.md) — el catálogo completo de chequeos, con la técnica y la severidad de cada uno.
* [`docs/03-fuentes-externas.md`](docs/03-fuentes-externas.md) — qué APIs y feeds consulta y cuáles necesitan key.
* [`docs/04-preguntas-frecuentes.md`](docs/04-preguntas-frecuentes.md) — respuestas rápidas ("¿hace ping?", "¿es intrusivo?").

El diseño interno del modelo de datos y las reglas de negocio vive en la carpeta `spec/` (no versionada).

---

## 🚀 Características Principales

* **Recon pasivo e Inteligencia de Amenazas (OSINT):**
  - Consulta pasiva de DNS, WHOIS y certificados en `crt.sh`.
  - Integración nativa con proveedores de intel externa: **Shodan**, **VirusTotal**, **AbuseIPDB**, **Hunter.io**, **Have I Been Pwned (HIBP)** y **Dehashed**.
  - **Diagnóstico de Conectores OSINT**: Diagnósticos en tiempo real sobre el estado de cada conector (configuración correcta, sin datos indexados o fallos de API).
* **Detección de Almacenamiento Expuesto:**
  - Identificación de buckets y contenedores abiertos públicamente en **Amazon S3**, **Google Cloud Storage (GCS)**, **Azure Blob Storage** y **DigitalOcean Spaces (`dos`)**.
  - Listado y extracción estructurada de los primeros 500 archivos (blobs) expuestos con sus metadatos (fecha, tamaño y host).
* **Auditoría de Rutas Sensibles y Evasión de WAF (Falsos Positivos):**
  - Búsqueda de copias de seguridad, variables de entorno, directorios de desarrollo, `phpinfo()`, secretos y consolas expuestas: `/.env`, `/.git/HEAD`, `/wp-config.php.bak`, `/phpinfo.php`, `/.secrets`, `/phpmyadmin/`, `/adminer.php`, entre otros.
  - **Validación inteligente por firmas y magic bytes**: Evita falsos positivos causados por WAFs (ModSecurity, Cloudflare, AWS WAF, etc.) o CDN que devuelven `200 OK` con HTML o texto plano genérico de bloqueo frente a peticiones inexistentes.
* **Chequeo de Configuración Perimetral:**
  - Seguridad en correo electrónico: registros SPF, DMARC, selector DKIM y MTA-STS.
  - Cabeceras HTTP ausentes o mal configuradas: CSP, HSTS, CORS comodín y cookies sin directivas seguras.
  - Inspección TLS/SSL: Protocolos débiles (TLS 1.0/1.1), suite de cifrados sin PFS, vigencia de certificados y firma JARM simplificada.
* **Escaneo Activo de Puertos (Bajo Autorización):**
  - Descubrimiento rápido y mapeo de puertos y servicios HTTP/HTTPS expuestos.

---

## 🛠️ Instalación y Uso Rápido (Docker)

La forma más rápida de ejecutar la interfaz web de `Tea Junting Scaner` es mediante Docker:

### Con Docker Compose

1. Copia la plantilla de configuración de entorno:
   ```bash
   cp .env.example .env
   ```
2. Completa las API keys de los proveedores que tengas disponibles en el archivo `.env` (todas son opcionales; las faltantes se deshabilitarán automáticamente en el flujo).
3. Levanta el servicio:
   ```bash
   docker compose up -d --build
   ```

### Con Docker Directo

Construye la imagen localmente:
```bash
docker build -t tjscan .
```

Ejecuta el contenedor persistiendo los datos y mapeando el puerto de la UI web:
```bash
docker run -d --name tjscan -p 8090:8090 \
  -e TJSCAN_SHODAN_API_KEY=tu_shodan_key_aqui \
  -v tjscan-data:/data \
  tjscan
```

Accede a la interfaz en tu navegador en `http://localhost:8090`.

---

## 💻 Interfaz de Línea de Comandos (CLI)

Puedes compilar y utilizar la herramienta directamente desde la terminal:

```bash
# Compilar el binario
go build -o tjscan ./cmd/tjscan

# Ejecutar escaneo pasivo y de inteligencia de amenazas sobre un objetivo
./tjscan run --target example.com

# Guardar el reporte directamente en un PDF (también acepta formatos .json, .csv, .txt)
./tjscan run --target example.com --output reporte.pdf

# Ejecutar incluyendo escaneo activo (requiere confirmación de autorización)
./tjscan run --target example.com --active --i-am-authorized

# Mostrar los detalles de una corrida almacenada históricamente
./tjscan show 42

# Comparar (diff) qué cambió entre dos corridas distintas del mismo objetivo
./tjscan diff 40 42

# Inicializar y levantar el servidor web local en un puerto específico
./tjscan serve --port 8090
```

---

## 📁 Estructura del Proyecto

El desarrollo sigue un diseño limpio y modular:
* `/cmd/tjscan`: Entrypoint del binario y definición de los subcomandos de la CLI.
* `/internal/domain`: Entidades y tipos de datos del dominio de seguridad.
* `/internal/store`: Capa de persistencia (Base de datos SQLite embebida).
* `/internal/providers`: Conectores con APIs externas de inteligencia (OSINT).
* `/internal/recon`: Módulos de reconocimiento pasivo y enumeración DNS/Whois.
* `/internal/scanner`: Motor de escaneo activo de puertos y probing HTTP.
* `/internal/checks`: Lógica de auditoría de seguridad y firmas de vulnerabilidades.
* `/internal/report`: Generadores de reportes en formatos TXT, PDF, JSON y CSV.
* `/internal/web`: Servidor API y plantillas de la interfaz de usuario web (`html/template` + `htmx` + `Alpine.js` vendorizados).

---

## ⚖️ Licencia

Este proyecto se distribuye bajo los términos de la licencia **GNU General Public License v3.0**. Consulta el archivo [`LICENSE`](LICENSE) para obtener más detalles.
