# Progreso del plano plano-integraciones-webhooks

Anotar cada paso terminado (por si se corta la sesión).

- [x] 1a. Leída la guía (INDICE, 04 seguridad, 05 integraciones, 11 cola en base, 16 automatizaciones) y el
      plano plano-leads-formulario-ia-crm (firmas, cola CRM, tablero con CSRF, Sheets con RAW).
- [x] 1b. Investigar documentación oficial y escribir APRENDIZAJE.md (firmas Slack y Standard Webhooks
      comprobadas con los ejemplos oficiales)
- [x] 2. Construir: conector/ (tiempo, config, firmas, reglas, almacen, conectores, simuladores, procesador, app),
      reglas.yaml de ejemplo, .env.example, requirements.txt, .gitignore, pytest.ini. Venv creado.
- [x] 3. Probar: 176 pruebas pasan (tests/test_firmas, test_reglas, test_cola, test_conectores, test_app).
      Bug encontrado: 415 salía como 400 (se decidía por el texto del error). demo.py da DEMO OK en < 1 s.
- [x] 4. Perfeccionar (instalación limpia, servidor real, revisar_entrega.py, relectura)
      - [x] 4a. Instalación limpia en salidas/instalacion-limpia: 178 pruebas pasan y DEMO OK.
      - [x] 4b. Servidor real (uvicorn, puerto 8811): salud, webhook firmado, duplicado, firma falsa (401),
            origen desconocido (404), worker entregó, API con clave mala (401), panel, reenviar. Apagado.
      - [x] 4c. revisar_entrega.py: solo marca que falta README (paso 5).
      - [x] 4d. Relectura: fecha_local tomaba fechas sin zona con la hora de la PC y no convertía Unix
            (Stripe 'created'). Arreglado en tiempo.desde_texto + 6 pruebas. 184 pasan.
- [x] 5. Documentar: README, PLANO.json, ESTADO.json, LICENSE, Dockerfile, .dockerignore, Procfile,
      enviar_webhook.py + ejemplos/formulario.json (probado contra uvicorn real). revisar_entrega.py: sin
      problemas. Instalación limpia resincronizada: 184 pasan, DEMO OK.
- [x] 6. Git: repo main, identidad local markbackend (noreply), commit "Plano base: ...", remote origin
      https://github.com/markbackend/plano-integraciones-webhooks.git. Sin push (falta crear el repo y subirlo).

## Revisión (28-11-2026)

Revisor que no lo construyó. Leído README, ESTADO.json, APRENDIZAJE.md y todo `conector/`, tests, demo y scripts.

- Instalación limpia en `salidas/revision` (clon del commit, venv nuevo, siguiendo el README tal cual):
  184 pruebas pasan, DEMO OK. Servidor real con uvicorn (puerto 8813) y `.env` copiado de `.env.example`:
  `enviar_webhook.py` (200 y luego duplicado), `/salud`, panel con y sin clave (200/401), API de eventos (entrega
  ok), firma falsa (401), origen sin secreto (503), origen desconocido (404). Todo coincide con el README.
- Bugs encontrados (cada uno con su prueba en `tests/test_revision.py`, escrita antes del arreglo y fallando):
  1. `NaN`/`sNaN`/`Infinity` en un campo del webhook: el filtro (`>=`, `==`) lanzaba `InvalidOperation` y
     `entero` lanzaba `OverflowError` → el webhook respondía 500, no se guardaba y el proveedor reintentaba para
     siempre. `numero` con `NaN` mandaba un JSON inválido. Exponentes absurdos (`1e5000`) rompían `json.dumps` y
     `1e999999999` podía colgar `int()`. Arreglo: `_numero` devuelve None para no finitos y exponentes > 30.
  2. JSON muy anidado: `RecursionError` (no es `ValueError`) → 500. Con ~900 niveles `json.loads` pasa pero
     guardarlo fallaba. Arreglo: límite de 64 niveles medido sin recursión → 400.
  3. `fecha_local` con milisegundos Unix (13 dígitos, JavaScript) no convertía y `local()` lanzaba ValueError.
  4. Ids externos de más de 200 caracteres se recortaban: dos eventos distintos con el mismo comienzo se tomaban
     como duplicados (se perdía el segundo). Ahora se usa el hash del id completo.
  5. Entrega "veneno" que tumba el proceso: al liberarse por colgada volvía a la cola para siempre aunque no le
     quedaran intentos. Ahora pasa a fallida.
  6. "Reenviar" una entrega que ya había salido bien no hacía nada en Sheets ("la fila ya estaba") ni en APIs con
     `Idempotency-Key`, aunque el panel dijera "reenviada". Ahora recibe una clave nueva; las fallidas conservan
     la suya (prueba de no regresión).
  7. Docker: `.env.example` traía `BASE_DATOS=datos/conector.db` y `docker run --env-file .env` pisaba el
     `/datos/conector.db` de la imagen → la cola quedaba fuera del volumen y se perdía en cada deploy. Arreglo:
     la línea queda comentada y el README agrega `-e BASE_DATOS=/datos/conector.db`.
- Documentación externa contrastada con las páginas oficiales vigentes (Shopify, Stripe, Slack, Standard
  Webhooks, Mercado Pago, WooCommerce, Telegram, Sheets, HubSpot, precios, smtplib): todo lo central coincide.
  Correcciones en APRENDIZAJE.md ("Verificado en la revisión"): rutas `/crm/v3/` de HubSpot ahora legacy, límites
  de HubSpot por "apps distribuidas en forma privada" y tope diario, errores de Slack sin código HTTP en la doc
  actual (`rollup_error` ya no figura). README: filtros (`fecha_local` en ms, NaN → null, WooCommerce
  `date_created_gmt`), comportamiento de Reenviar, comando de Docker y conteo de pruebas.
- Resultado: 194 pruebas pasan (184 + 10 nuevas), DEMO OK.
- Sin probar: cuentas reales de todos los servicios, la imagen de Docker, el código HTTP del control de flujo de
  Telegram.

## 14-12-2026 - Firmas contra fuentes oficiales

- Sin cuentas reales ni paquetes nuevos: vectores publicados por cada proveedor y código de referencia oficial
  reproducido con la librería estándar (`tests/test_firmas_oficiales.py`, URL en cada prueba).
- Con vector oficial: GitHub, Shopify, Slack, Standard Webhooks y HMAC genérico (RFC 4231/2202). Solo referencia
  (no publican vector): Stripe, Mercado Pago, WooCommerce; Meta sin vector propio.
- Arreglado: `ts` de Mercado Pago en milisegundos (13 dígitos) se rechazaba siempre; `data.id` en mayúsculas
  firmado tal cual (como el SDK) se rechazaba; secreto Standard Webhooks sin `=` final se rechazaba.
- Nuevo `firmas.problema_secreto`: secreto mal copiado → el log dice la variable y el valor exacto que va.
- Resultado: 247 pruebas pasan (194 + 53 nuevas), DEMO OK.
