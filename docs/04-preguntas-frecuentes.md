# 04 — Preguntas frecuentes

Respuestas cortas para cuando alguien pregunta en el momento.

---

### ¿Hace ping?

**No.** No manda ICMP en ningún momento. El descubrimiento de puertos es un **TCP
connect** con timeout de 250 ms: intenta abrir la conexión y la cierra inmediatamente. Si
no abre, no se hace nada más con ese puerto.

Un host que no responde a ping igual se escanea sin problema, porque nunca dependió de
ICMP.

---

### ¿Revisa el HSTS?

**Sí, en dos niveles.** Primero si el header `Strict-Transport-Security` está presente
(si falta sobre HTTPS → `medium`). Y si está, analiza su valor: sin `max-age` válido →
`medium`; `max-age` menor a 6 meses → `low`; sin `includeSubDomains` → `low`.

Lo mismo con CSP: no sólo si está, también si tiene `'unsafe-inline'` / `'unsafe-eval'` o
orígenes que no restringen nada.

---

### ¿Es intrusivo? ¿Le puede romper algo al objetivo?

En modo pasivo (el default) **no toca al objetivo en absoluto**: sólo DNS, WHOIS, crt.sh
y APIs de terceros.

En modo activo abre conexiones TCP y hace GETs. No lanza exploits, no hace fuzzing, no
prueba credenciales, no manda payloads. El volumen depende del perfil de puertos: con
`normal` son 36 puertos por Asset; con `exhaustivo`, 1240. La concurrencia es 50.

---

### ¿Qué necesito para que corra el modo activo?

`--active --i-am-authorized` en la CLI, o el checkbox de confirmación en la web. Si se
pide `--active` sin el flag de autorización, se rechaza con `active_scan_not_authorized`
antes de mandar un solo paquete. La fecha y hora de la autorización queda registrada en
la corrida.

---

### ¿Puedo escanear mi red interna con esto?

No, y es deliberado. Cualquier objetivo que sea (o resuelva a) una IP privada, loopback,
link-local (incluye `169.254.0.0/16`, el rango de metadata de cloud) o multicast se
rechaza con `target_resolves_private`. Un Asset descubierto que resuelva a una IP interna
tampoco se escanea: queda registrado con una señal informativa.

Es protección contra SSRF y DNS-rebinding: evita que la herramienta se use como pivote
hacia adentro.

---

### ¿Cómo enumera subdominios?

Por dos vías independientes:

1. **crt.sh** (Certificate Transparency) durante la fase pasiva.
2. Los **SANs de los certificados** que encuentra durante el escaneo activo — un
   certificado puede tener nombres que nunca pasaron por logs de CT.

No hace fuerza bruta de subdominios con diccionario.

---

### Reportó `/.env` expuesto pero cuando entro no hay nada. ¿Es falso positivo?

Debería ser raro, porque hay dos filtros antes de reportar:

1. **Ruta canario**: antes de probar nada se pide una ruta inventada. Si el servidor
   responde 200 a eso, responde 200 a todo, y cualquier candidato con status y tamaño
   parecidos se descarta. Cuando pasa, la corrida emite una señal `info` diciendo cuántos
   candidatos se descartaron.
2. **Validación por firma**: un `/.env` sólo se reporta si el body tiene al menos una
   línea `CLAVE=VALOR`; un `.zip` sólo si empiezan con los magic bytes `PK\x03\x04`; y
   cualquier body con frases típicas de bloqueo (`access denied`, `forbidden`,
   `cloudflare`…) se descarta.

Si aun así ves un falso positivo, revisá el `detail` de la señal: trae la ruta exacta que
respondió.

---

### Dice "posibles CVE para WordPress 6.4.2". ¿Está confirmado que es vulnerable?

**No.** Ese chequeo consulta NVD por búsqueda de texto libre (`keywordSearch`), no por
match exacto de producto y versión (CPE). Puede traer CVEs de otro software que mencione
las mismas palabras, o CVEs ya parcheados en esa versión exacta. El título de la señal
dice explícitamente "revisar manualmente".

Distinto es el cruce con **CISA KEV**: ahí sí, un CVE que aparece en el catálogo está
confirmado como explotado activamente en el mundo real. Pero ese cruce depende de que
Shodan haya traído CVEs para el Asset.

---

### Dice "la respuesta parece ser challenge de Cloudflare". ¿Qué significa para el resto del reporte?

Que lo que se analizó puede ser la página del WAF, no el sitio real. Un header de
seguridad que aparece como ausente puede estar perfectamente configurado detrás del
bloqueo.

La señal es una advertencia de interpretación, **no suprime el resto de los chequeos** a
propósito: se sigue reportando todo, y quien lee el reporte decide qué tan confiable es
esa parte.

---

### ¿Por qué no encontró buckets de almacenamiento?

El chequeo genera nombres candidatos a partir del **campo de organización del WHOIS**. Si
el WHOIS falló, está anonimizado (muy común con servicios de privacidad de registrador) o
no trae ese campo, no hay de dónde generar candidatos y el chequeo no corre.

Tampoco es exhaustivo cuando sí corre: prueba 7 patrones de nombre por proveedor, no un
diccionario.

---

### ¿Por qué el reporte de DKIM dice "ningún selector común respondió" si sí tenemos DKIM?

Porque se prueban 6 selectores comunes (`default`, `google`, `selector1`, `selector2`,
`k1`, `mail`). Si la organización usa un selector propio, no hay forma de descubrirlo sin
tener acceso a un correo real enviado por ese dominio. Es una limitación asumida, no un
bug.

---

### ¿Qué pasa si le corto a la mitad (Ctrl+C)?

Se detienen las conexiones nuevas, pero **todo lo ya recolectado se conserva**. La
corrida queda marcada como `cancelled` en vez de `completed`. Lo mismo con
`POST /api/v1/runs/{id}/cancel`.

---

### ¿Qué pasa si una fuente externa se cae o no tengo su API key?

Nada grave, por diseño. Una fuente sin key se deshabilita en silencio. Una que falla o da
timeout deja una advertencia en `runs.error` y la corrida sigue con el resto. Ningún
chequeo individual puede tumbar una corrida.

Lo que sí cambia son las dependencias entre fuentes:

- Sin **Shodan** no hay CVEs que cruzar contra CISA KEV.
- Sin **Hunter.io** no hay emails que consultar en HIBP.
- Sin **WHOIS** con campo de organización no se generan candidatos de bucket.

---

### ¿Puedo correr sólo una parte?

Sí: `--checks email,tls,headers`. Nombres válidos: `ports`, `email`, `headers`, `sri`,
`storage`, `exposed_paths`, `subtakeover`, `tls`, `tech`, `typosquat`, `dorking`,
`threat_intel`. Un nombre mal escrito es un error (`unknown_check`), no una omisión
silenciosa.

Ojo con una dependencia: `headers`, `sri`, `tech`, `tls` y `exposed_paths` se computan
sobre la respuesta HTTP que descarga `ports`. Si los pedís sin `ports` en la misma
selección, se omiten con una advertencia (no rompen la corrida).

Lo mismo con providers: `--providers shodan,virustotal`. Pedir uno sin key configurada sí
es un error (`provider_not_configured`).

---

### ¿Guarda historial? ¿Puedo comparar dos escaneos?

Sí. Todo va a SQLite y cada corrida queda asociada al objetivo. `tjscan diff 40 42` (o
`GET /api/v1/diff?from=40&to=42`) compara dos corridas del **mismo** objetivo y muestra
qué apareció y qué desapareció. El `from` tiene que ser anterior al `to`.

---

### ¿En qué formatos exporta?

`json`, `csv`, `txt` y `pdf`. En la CLI el formato se infiere de la extensión de
`--output`; en la API es `GET /api/v1/runs/{id}/export?format=...`. `txt` y `pdf`
comparten el mismo modelo de reporte legible: el PDF es ese mismo reporte renderizado, no
un contenido distinto.

---

### ¿Verifica el certificado TLS al conectarse?

No, y es a propósito (`InsecureSkipVerify`). Hay que poder inspeccionar un certificado
vencido o autofirmado para reportarlo, no rechazar la conexión por él. Queda documentado
como advertencia visible en la CLI y en la web.

---

### ¿Sigue redirects?

El probe no: un 3xx se reporta tal cual, porque seguir el `Location` saltaría fuera del
dial pinning hacia un host no validado. La cadena la audita un chequeo aparte, que sigue
hasta 5 saltos pinneado a la misma IP, y si un salto apunta a otro host lo registra pero
no lo sigue.
