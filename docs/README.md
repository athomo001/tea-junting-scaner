# Documentación de Tea Junting Scaner

Esta carpeta responde tres preguntas: qué es, qué revisa y cómo lo revisa.

| Documento | Para qué sirve |
|---|---|
| [01-que-hace.md](01-que-hace.md) | Qué es la herramienta, qué **no** es, y el paso a paso de un escaneo |
| [02-que-revisa.md](02-que-revisa.md) | El catálogo completo: cada chequeo, cómo lo hace y qué reporta |
| [03-fuentes-externas.md](03-fuentes-externas.md) | Qué APIs y feeds consulta, cuáles necesitan key y qué pasa si falta |
| [04-preguntas-frecuentes.md](04-preguntas-frecuentes.md) | Respuestas rápidas: "¿hace ping?", "¿revisa HSTS?", "¿es intrusivo?" |

---

## Respuesta corta

Tea Junting Scaner toma un dominio o una IP y arma el mapa de todo lo que esa
organización tiene expuesto a internet, junto con los problemas de configuración que
encuentra en ese mapa. Trabaja en dos modos: **pasivo** (nunca toca al objetivo, sólo
consulta DNS, WHOIS, Certificate Transparency y APIs de inteligencia de terceros) y
**activo** (sí conecta contra el objetivo, y sólo corre si el operador confirma que está
autorizado).

Las 13 cosas que revisa, en una línea cada una:

| # | Categoría | Qué revisa |
|---|---|---|
| 1 | `email` | SPF, DMARC, DKIM, MTA-STS y BIMI del dominio |
| 2 | `headers` | HSTS, CSP, X-Frame-Options, CORS, cookies inseguras y cadenas de redirect HTTP |
| 3 | `sri` | Scripts y hojas de estilo externas cargadas sin `integrity` |
| 4 | `tls` | Certificado (vencimiento, autofirmado, revocación), versiones TLS 1.0–1.3, cifrados sin PFS, fingerprint |
| 5 | `tech` | Qué CMS/framework/servidor corre, WAF/CDN al frente, proxies expuestos y CVEs de la versión del CMS |
| 6 | `exposed_paths` | `/.env`, `/.git/`, backups, dumps SQL, `phpinfo.php`, phpMyAdmin, listados de directorio, `robots.txt` |
| 7 | `storage` | Buckets públicos en S3, Azure Blob, Google Cloud Storage y DigitalOcean Spaces |
| 8 | `exposed_ports` | Puertos de administración o base de datos abiertos a internet (SSH, RDP, MySQL, Mongo, Redis…) |
| 9 | `subtakeover` | CNAMEs apuntando a servicios no reclamados (toma de subdominio) |
| 10 | `typosquat` | Dominios parecidos al tuyo ya registrados (phishing, suplantación de marca) |
| 11 | `dorking` | Documentos y secretos del dominio ya indexados en buscadores y en GitHub |
| 12 | `threat_intel` | Cruce contra CISA KEV, Feodo Tracker, ThreatFox y URLhaus |
| 13 | `breach` | Credenciales del dominio filtradas en brechas conocidas (HIBP, Dehashed) |

Más un inventario de activos: subdominios, IPs, registros DNS, WHOIS y datos de
Shodan, VirusTotal, AbuseIPDB y Hunter.io.

---

## Las dos frases que evitan un malentendido

1. **No hace `ping` (ICMP).** El descubrimiento de puertos es un TCP connect de 250 ms.
   Ver [04-preguntas-frecuentes.md](04-preguntas-frecuentes.md).
2. **Sin `--active --i-am-authorized`, la herramienta nunca abre una conexión contra el
   objetivo.** Todo lo demás sale de fuentes públicas y de terceros.
