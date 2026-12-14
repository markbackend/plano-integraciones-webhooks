# Aprendizaje: conector entre herramientas (webhooks, cola y reintentos)

Investigado el 28-11-2026 en la documentación oficial de cada servicio. Lo marcado **SIN CONFIRMAR** no lo
encontré en una fuente oficial: no tomarlo como cierto sin revisar.

## Lo que ya sabía (guía de Mark)

- Tema 04: firma HMAC sobre el cuerpo **crudo**, `compare_digest` sobre **bytes** (con `str` no ASCII lanza
  TypeError → un 500 provocado por un atacante), hora con tolerancia contra reenvíos.
- Tema 05: webhook = firma → guardar con id único (dedupe) → 2xx rápido → procesar después. Reintentos solo para
  red/408/429/5xx, con backoff + jitter, respetando `Retry-After`. Ser tolerante con campos nuevos del proveedor.
- Tema 11: cola en SQLite con reclamo atómico `UPDATE ... RETURNING` (SQLite >= 3.35; acá 3.49.1) y estado
  "muerto" tras N intentos. Faltaba en la guía: devolver a la cola los trabajos "tomados" por un proceso que murió
  → este plano lo hace (`ENVIO_COLGADO_MIN`).
- Tema 16: Sheets por cuenta de servicio, límites por minuto, n8n con licencia "Sustainable Use".
- Plano de leads: firmas Meta/Typeform/formulario, Sheets con `RAW` y apóstrofo contra fórmulas, HubSpot por
  `batch/upsert` con `idProperty=email`. Plano de Mercado Pago: manifest de `x-signature`.

## Firmas de webhooks entrantes

| Esquema | Encabezado | Qué se firma | Codificación | Id para dedupe |
|---|---|---|---|---|
| GitHub | `X-Hub-Signature-256: sha256=...` | cuerpo crudo | hex | `X-GitHub-Delivery` (igual en reentregas) |
| Stripe | `Stripe-Signature: t=..,v1=..` | `"{t}.{cuerpo}"` | hex | `id` del evento (`evt_...`) |
| Shopify | `X-Shopify-Hmac-SHA256` | cuerpo crudo | base64 | `X-Shopify-Webhook-Id` |
| WooCommerce | `X-WC-Webhook-Signature` | cuerpo crudo | base64 | **ninguno confiable** → hash del cuerpo |
| Slack (Events) | `X-Slack-Signature: v0=..` + `X-Slack-Request-Timestamp` | `"v0:{ts}:{cuerpo}"` | hex | `event_id` |
| Standard Webhooks | `webhook-id`, `webhook-timestamp`, `webhook-signature: v1,..` | `"{id}.{ts}.{cuerpo}"` | base64 | `webhook-id` |
| Mercado Pago | `x-signature: ts=..,v1=..` + `x-request-id` | `id:{data.id};request-id:{..};ts:{..};` | hex | `id` |
| Telegram | `X-Telegram-Bot-Api-Secret-Token` | (token fijo, sin HMAC) | - | `update_id` |

Trampas por proveedor:

- **GitHub**: responder 2xx en 10 s o la entrega cuenta como fallida. Que reintente solo: **SIN CONFIRMAR** (la doc
  solo describe reenvío manual) → si se pierde algo, reenviar desde la pantalla del webhook en GitHub.
- **Stripe**: el encabezado puede traer entradas extra (`v0=`, y de depuración) en cualquier orden → parsear por
  clave e ignorar lo desconocido. Puede traer **varios `v1`** mientras rota el secreto (hasta 7 días) → aceptar si
  coincide alguno. El secreto `whsec_...` de Stripe se usa **tal cual** (no se decodifica, a diferencia de Standard
  Webhooks). Tolerancia por defecto de sus librerías: 5 min. Reintenta hasta 3 días en vivo; cada reintento trae `t`
  y firma nuevos (por eso el dedupe es por `id`, no por firma). No garantiza el orden.
- **Shopify**: corta a 1 s para conectar y 5 s el pedido completo; reintenta 8 veces en 4 h y **borra la
  suscripción** (si se creó por API) tras 8 fallas seguidas. `X-Shopify-Event-Id` se comparte entre suscripciones
  → usar `X-Shopify-Webhook-Id` para dedupe. Responder rápido es crítico: por eso este plano solo encola.
- **WooCommerce**: sin hora en la firma (no hay protección contra reenvío más que el dedupe). Se desactiva solo
  tras 5 entregas seguidas sin 2xx. `X-WC-Webhook-Delivery-ID` es el id del registro de entrega, **no** sirve
  para dedupe. Calendario de reintentos y timeout: **SIN CONFIRMAR**. Al crear el webhook WooCommerce manda un
  "ping" que no es JSON (`webhook_id=N`, formulario) → este plano acepta formularios y lo registra sin romper.
- **Slack Events API**: responder en 3 s; reintenta 3 veces (enseguida, 1 min, 5 min) con `x-slack-retry-num`.
  Al registrar la URL manda `url_verification` con `challenge` → hay que devolverlo (texto plano o JSON).
  Tolerancia de 5 min en la hora (lo dice la doc). Probado con el ejemplo oficial de su doc (prueba automática).
- **Standard Webhooks** (Svix, Resend, Clerk y otros): el secreto es `whsec_` + base64 → decodificar para la clave.
  Lista de firmas separadas por espacio. La spec recomienda timeout 15-30 s, reintentos con backoff y jitter, y
  tratar **410 como "dejá de mandar"**. Tolerancia de hora concreta: **SIN CONFIRMAR** en la spec ("alguna
  tolerancia"); uso 5 min como las librerías. Probado con el vector de prueba de las librerías oficiales.
- **Mercado Pago**: igual que `plano-mercadopago-pagos` (data.id en minúsculas si es alfanumérico, se omiten las
  partes vacías). El aviso no trae el estado del pago: hay que consultarlo a la API (eso queda para el destino HTTP
  o para el plano de Mercado Pago).
  Revisión 14-12-2026 contra las pruebas del SDK oficial (sdk-python y sdk-java, `test_webhook_signature_validator`):
  usan `ts` de **13 dígitos (milisegundos)** y firman `data.id` **tal cual llegó** (la doc decía minúsculas). El
  conector acepta `ts` en segundos o milisegundos y `data.id` de las dos formas. Sin vector publicado: **SIN
  CONFIRMAR** con un aviso real si `ts` llega en ms. El SDK no aplica tolerancia de hora por defecto; acá son 5 min.
- **Verificación con vectores oficiales (14-12-2026)**: GitHub (doc), Shopify (pruebas de shopify-app-js), Slack
  (doc), Standard Webhooks (pruebas de la librería oficial) y HMAC (RFC 4231/2202) pasan con vector publicado. Stripe
  y WooCommerce no publican vector (solo código de referencia); Meta tampoco. Standard Webhooks: la librería acepta
  el secreto sin el `=` final; el conector lo rechazaba y se arregló. Ver `tests/test_firmas_oficiales.py`.

## Destinos (lo que este conector llama)

- **Slack, incoming webhooks**: POST JSON con `text` (obligatorio) y opcional `blocks`. La URL es un secreto.
  Límite: 1 mensaje por segundo por canal (ráfagas cortas toleradas); si se pasa, 429 con `Retry-After`.
  Errores documentados (changelog 2016): 400 `invalid_payload`, 403 `action_prohibited`, 404
  `channel_not_found`, 410 `channel_is_archived`, 500 `rollup_error`. `no_service` aparece en la doc actual pero su
  código HTTP está **SIN CONFIRMAR**. En el texto hay que escapar `&`, `<` y `>` (si no, Slack los toma como
  enlaces/menciones) → el conector escapa los valores que vienen del webhook.
- **Telegram `sendMessage`**: `https://api.telegram.org/bot<token>/sendMessage`, `chat_id` y `text` (1-4096
  caracteres). Respuesta `{"ok": false, "error_code", "description", "parameters": {"retry_after"}}`. Que el
  control de flujo use HTTP 429 está **SIN CONFIRMAR** en la página (sí `retry_after`): el conector lee
  `retry_after` del cuerpo sea cual sea el código. Se manda sin `parse_mode` (texto plano: un `*` o `<` del
  cliente no rompe el mensaje). Más de 4096 se recorta. El token va en la URL → nunca loguear la URL.
- **Google Sheets `values.append`**: `POST /v4/spreadsheets/{id}/values/{rango}:append` con
  `valueInputOption=RAW` (se guarda tal cual: nadie mete fórmulas) e `insertDataOption=INSERT_ROWS`. Cuota: 300
  escrituras/min por proyecto y **60/min por usuario por proyecto**; 429 → backoff con jitter hasta 32-64 s.
  `append` **no es idempotente**: si se corta la respuesta y se reintenta, duplica → el conector pone en la
  columna A una clave de la entrega y, antes de agregar, busca si ya está.
- **HubSpot contactos**: Bearer con token de app privada. Upsert por email con
  `POST /crm/v3/objects/contacts/batch/upsert` (`idProperty: email`), máximo 100 por lote. Es idempotente por
  diseño (no duplica). La guía actual usa rutas con fecha (`/crm/objects/2026-09/contacts`); las rutas `/crm/v3/`
  siguen en el plano de leads, pero **no las comprobé en la guía actual** → la URL base es configurable. 409 al
  crear duplicado: **SIN CONFIRMAR** (solo foros). Límites apps privadas: 100 pedidos/10 s (Free/Starter), 190
  (Pro/Enterprise); 429 con `policyName`.
- **Email (smtplib)**: `SMTP(host, port, timeout=...)` + `starttls()` (587) o `SMTP_SSL` (465). El timeout es
  obligatorio (sin él puede colgarse). Que 587 = STARTTLS es la práctica estándar (RFC 6409), no está en la página
  de Python. El email **no tiene idempotencia**: un reintento después de un corte puede duplicar. Asuntos sin
  saltos de línea (inyección de encabezados): `email.message` ya los rechaza y además se limpian.
- **HTTP genérico** (ERP del cliente, n8n, Make, otro backend): el conector manda `Idempotency-Key` estable por
  entrega (la misma en cada reintento) y, si se configura, firma lo que manda (`X-Firma: t=..,v1=..`) para que
  el destino pueda verificar que viene de acá.

## Cuándo esto y cuándo n8n / Make / Zapier (precios a nov-2026)

- **Zapier** cobra por **tarea**: cada paso de acción que se ejecuta bien es 1 tarea (disparador, Filter,
  Formatter y Paths no cuentan). Pro desde USD 19,99/mes (anual) con 750 tareas; el excedente en planes mensuales
  vale 2,5 veces. Fuente: https://zapier.com/pricing
- **Make** cobra por **créditos**: en general 1 crédito por acción de módulo (Router y manejadores de error no
  cuentan). Plan gratis 1.000 créditos/mes. Fuente: https://www.make.com/en/pricing
- **n8n** cobra por **ejecución** completa del flujo (no por paso): Starter 20 EUR/mes 2.500 ejecuciones, Pro 50
  EUR/mes 10.000 (anual). Autoalojado no cobra por ejecución pero tiene licencia "Sustainable Use".
  Fuente: https://n8n.io/pricing/
- Cuenta rápida: 3.000 pedidos/mes que van a planilla + Slack + CRM = 9.000 tareas en Zapier o créditos en Make.
  Con este conector el costo es un servidor chico (USD 5-7/mes) sin importar los pasos.

## Lo que no pude confirmar (resumen)

1. Reintentos automáticos de GitHub.
2. Calendario de reintentos y timeout de WooCommerce.
3. Código HTTP del error `no_service` de Slack.
4. Que Telegram responda HTTP 429 en el control de flujo (sí confirmado `retry_after`).
5. 409 de HubSpot al crear duplicado y vigencia de las rutas `/crm/v3/` frente a las nuevas con fecha.
6. Tolerancia de hora de Standard Webhooks (la spec no da número).

Nada de esto se probó con cuentas reales: todo contra simuladores con el formato de la documentación.

## Verificado en la revisión (28-11-2026)

Se releyeron las páginas oficiales para contrastar lo de arriba:

- **Confirmado**: Shopify (`X-Shopify-Hmac-SHA256` base64; para duplicados la doc dice usar
  `X-Shopify-Webhook-Id`; `X-Shopify-Event-Id` se comparte entre suscripciones; 1 s / 5 s; 8 reintentos en 4 h y
  borra la suscripción creada por API). Stripe (firma, 5 min, varios `v1` hasta 7 días al rotar, reintentos hasta 3
  días en vivo). Slack (firma `v0`, ±5 min; Events API 3 s y 3 reintentos con `x-slack-retry-num`, en la página
  `docs.slack.dev/apis/events-api`; además existen `x-slack-retry-reason` y `x-slack-no-retry`). Standard Webhooks
  (encabezados, contenido firmado, `whsec_`, 410 = dejar de mandar; sigue sin dar un número de tolerancia).
  WooCommerce (firma y se desactiva tras 5 entregas fallidas seguidas). Telegram (`secret_token` de 1-256
  caracteres `A-Za-z0-9_-`, texto 1-4096, `retry_after`). Sheets (endpoint, `INSERT_ROWS`, 300 y 60 escrituras/min,
  429 con backoff). HubSpot (`/crm/v3/objects/contacts/batch/upsert` con `idProperty: email`, máximo 100). Precios
  de Zapier, Make y n8n. Firmas de `smtplib` (`context` es solo por nombre).
- **Corregido / ampliado**:
  - HubSpot: la guía actual usa rutas con fecha (`/crm/objects/2026-09/contacts`); las `/crm/v3/` siguen
    documentadas pero como **legacy**, sin fecha de baja publicada. Los límites de 100 y 190 pedidos/10 s ahora se
    aplican a "apps distribuidas en forma privada"; hay además tope diario por cuenta (250.000 Free/Starter, 625.000
    Pro, 1.000.000 Enterprise). La doc avisa que el upsert por email no admite "upserts parciales": este conector
    manda un contacto por pedido, así que no lo afecta.
  - Slack incoming webhooks: la página actual lista los nombres de error (`invalid_payload`, `no_service`,
    `channel_not_found`...) pero no el código HTTP de cada uno; `rollup_error` ya no figura. El límite de 1 mensaje
    por segundo está en la página de límites, no en la de incoming webhooks.
  - Mercado Pago: la página muestra el formato `ts=...,v1=...` y que `data.id` viaja en la URL; el texto exacto del
    manifest no se pudo leer (pestaña sin SDK) → se mantiene el del plano de Mercado Pago, que ya se probó. Corta a
    los 22 s y reintenta cada 15 min.
  - Telegram: la doc solo menciona HTTP 429 en el método `close`; para el control de flujo sigue **SIN
    CONFIRMAR** el código (el conector se guía por `retry_after`).
  - Shopify: que `X-Shopify-Webhook-Id` sea el mismo en cada reintento no está escrito, se deduce de que la doc lo
    recomienda para descartar duplicados.

## Fuentes

- GitHub, validar entregas: https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries
- GitHub, buenas prácticas: https://docs.github.com/en/webhooks/using-webhooks/best-practices-for-using-webhooks
- Stripe, webhooks: https://docs.stripe.com/webhooks
- Shopify, verificar entregas: https://shopify.dev/docs/apps/build/webhooks/verify-deliveries
- Shopify, HTTPS y reintentos: https://shopify.dev/docs/apps/build/webhooks/subscribe/https
- Shopify, duplicados: https://shopify.dev/apps/build/webhooks/ignore-duplicates
- Slack, verificar pedidos: https://docs.slack.dev/authentication/verifying-requests-from-slack
- Slack, Events API por HTTP: https://docs.slack.dev/apis/events-api/using-http-request-urls
- Slack, Events API (reintentos): https://docs.slack.dev/apis/events-api
- Mercado Pago, webhooks: https://www.mercadopago.com.ar/developers/es/docs/your-integrations/notifications/webhooks
- Slack, incoming webhooks: https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks
- Slack, límites: https://docs.slack.dev/apis/web-api/rate-limits
- Slack, errores de incoming webhooks: https://docs.slack.dev/changelog/2016-05-17-changes-to-errors-for-incoming-webhooks
- Standard Webhooks, spec: https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md
- WooCommerce, webhooks: https://developer.woocommerce.com/docs/apis/rest-api/v3/webhooks/
- Telegram Bot API: https://core.telegram.org/bots/api
- Google Sheets, append: https://developers.google.com/workspace/sheets/api/reference/rest/v4/spreadsheets.values/append
- Google Sheets, límites: https://developers.google.com/workspace/sheets/api/limits
- HubSpot, contactos: https://developers.hubspot.com/docs/api-reference/latest/crm/objects/contacts/guide
- HubSpot, límites de uso: https://developers.hubspot.com/docs/developer-tooling/platform/usage-guidelines
- Python, smtplib: https://docs.python.org/3/library/smtplib.html
- AWS, backoff con jitter: https://aws.amazon.com/blogs/architecture/exponential-backoff-and-jitter/
- Precios: https://zapier.com/pricing , https://www.make.com/en/pricing , https://n8n.io/pricing/
