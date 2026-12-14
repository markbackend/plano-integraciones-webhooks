# Conector entre herramientas: webhooks, cola y reintentos

Servicio en **Python + FastAPI + SQLite** que conecta las herramientas que un negocio ya usa, sin pagar por
tarea a Zapier, Make o n8n:

- **Recibe webhooks** (Shopify, Stripe, WooCommerce, GitHub, Slack, Mercado Pago, Telegram, Svix/Resend/Clerk
  o el sitio propio del cliente) y **verifica la firma** de cada uno.
- Los guarda en una **cola persistente** en SQLite y responde enseguida (los proveedores cortan a los 3-10 s).
- Los **reparte según reglas en YAML**: origen, filtro, mapeo de campos y destinos.
- Destinos incluidos: **HTTP genérico** (API o ERP del cliente, n8n, Make), **Google Sheets**, **Slack**,
  **Telegram**, **email (SMTP)** y **HubSpot** (CRM).
- **Reintentos con backoff** exponencial y jitter (respeta `Retry-After`), **idempotencia** por id de evento y
  **dead-letter**: lo que no se pudo mandar queda en "fallidas" con su error.
- **Panel web** con clave: eventos, detalle de cada intento, fallidas y botón **Reenviar** (de a una o todas).
- **Simuladores** de todos los destinos: se prueba todo sin internet ni cuentas.

## Qué resuelve

El caso típico: "cuando entra una venta en la tienda quiero que se anote en la planilla, le avise al dueño por
Telegram y se cargue en el ERP; y si el ERP está caído, que no se pierda". Con un Zap eso son 3 tareas por
venta y, si un paso falla, hay que enterarse y rehacerlo a mano. Acá cada venta es un evento guardado; cada
destino es una entrega con su propio estado, reintentos y botón de reenvío. Si el servidor se reinicia, la cola
sigue donde estaba.

## Pedidos reales de Workana que cubre

- "Integrar las herramientas que ya uso" (tienda + planilla + CRM + avisos).
- "Cuando entra un pedido de Shopify / WooCommerce que se cargue en mi sistema / ERP".
- "Pasar los leads del formulario de la web al CRM y avisarme por mail o Telegram".
- "Avisos a Slack cuando falla un pago de Stripe".
- "Migrar mis Zaps / escenarios de Make a algo propio porque me cobran mucho por tarea".
- "Recibir webhooks de un proveedor y reenviarlos a mi API con reintentos".

## Cuándo conviene esto y cuándo n8n / Make / Zapier

| Situación | Recomendación |
|---|---|
| Muchos eventos por mes y pocos pasos fijos (ej. 3.000 pedidos x 3 destinos = 9.000 tareas en Zapier o créditos en Make) | **Este conector**: un servidor chico (USD 5-7/mes) sin importar la cantidad |
| Hace falta verificar firmas, no perder eventos, idempotencia y poder reenviar | **Este conector** (en Zapier/Make el reintento y el dedupe son limitados) |
| Los datos no pueden pasar por un tercero | **Este conector** o n8n autoalojado |
| El cliente quiere cambiar los flujos él mismo, con clics, seguido | **n8n / Make / Zapier** |
| Pocos eventos (decenas por mes) y muchas apps distintas (cientos de integraciones listas) | **Zapier / Make** (el plan gratis o el más barato alcanza) |
| Flujos largos con lógica que cambia todas las semanas, sin programador | **n8n / Make** |
| Una mezcla | Este conector recibe, verifica y encola; el destino HTTP llama a un webhook de n8n/Make para lo raro |

Cómo cobran (noviembre 2026, ver fuentes en `APRENDIZAJE.md`): Zapier por **tarea** (cada acción que se
ejecuta), Make por **créditos** (en general uno por módulo), n8n por **ejecución** del flujo completo (o gratis
autoalojado, con licencia "Sustainable Use"). Cambiar una regla de este conector es editar `reglas.yaml` y
reiniciar: no es para que el cliente lo toque solo si no es técnico.

## Probarlo en 1 minuto (sin cuentas ni claves)

```bash
python -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.txt     # Linux/Mac: .venv/bin/python
.venv/Scripts/python.exe demo.py
```

`demo.py` (menos de 1 segundo) recorre todo con destinos simulados y un reloj falso: llega un pedido de Shopify,
el ERP responde 503 dos veces y Slack pide esperar (429): se reintenta solo hasta que sale; Shopify repite el
aviso y no se duplica nada; una firma falsa se rechaza; Stripe avisa un pago rechazado a Slack; el formulario
del sitio crea el contacto en HubSpot y manda un mail; Telegram falla con un error definitivo, queda en
fallidas y se reenvía. Termina con `DEMO OK`.

En el navegador:

```bash
copy .env.example .env      # Linux/Mac: cp
# en .env: ADMIN_CLAVE (12+ caracteres) y SECRETO_FORMULARIO; dejar SIMULAR_DESTINOS=si
.venv/Scripts/python.exe -m uvicorn conector.app:crear_app_por_defecto --factory --port 8000
# en otra terminal, mandar un webhook firmado como lo haría el sitio:
.venv/Scripts/python.exe enviar_webhook.py formulario ejemplos/formulario.json
```

Abrir http://127.0.0.1:8000/admin (usuario cualquiera, clave = `ADMIN_CLAVE`). La documentación de la API está
en http://127.0.0.1:8000/docs.

## Endpoints

| Método | Ruta | Qué hace |
|---|---|---|
| POST | `/webhooks/{origen}` | Recibe un webhook: verifica firma, guarda, encola y responde 200 |
| GET | `/webhooks/{origen}` | Verificación de suscripción de Meta (`hub.challenge`), si el origen tiene `verify_token_env` |
| GET | `/salud` | Para el monitoreo del hosting (pendientes y fallidas) |
| GET | `/admin` | Panel: resumen, por destino, eventos con filtros |
| GET | `/admin/eventos/{id}` | Detalle: cuerpo recibido, datos mapeados, cada intento, botón Reenviar |
| GET | `/admin/fallidas` | Dead-letter: fallidas con su error, reenviar una o todas |
| GET | `/api/resumen`, `/api/eventos`, `/api/eventos/{id}`, `/api/entregas` | Lo mismo en JSON (`Authorization: Bearer <ADMIN_CLAVE>`) |
| POST | `/api/entregas/{id}/reenviar`, `/api/fallidas/reenviar` | Reenvío por API |
| POST | `/api/procesar` | Procesa la cola ahora (para un cron si `WORKER_EN_SERVIDOR=no`) |

Respuestas de `/webhooks`: 200 (guardado, o duplicado ya visto), 401 firma inválida (el motivo va solo al log),
404 origen desconocido, 413 cuerpo muy grande, 415 tipo no soportado, 400 JSON roto, 503 origen sin secreto en
el `.env` (el proveedor reintenta más tarde).

## Cómo funciona

```
proveedor --POST firmado--> /webhooks/tienda
   firma ok? --no--> 401
   id del evento (X-Shopify-Webhook-Id, evt_..., campo:id o hash del cuerpo) ya visto? --sí--> 200 duplicado
   reglas: filtro -> mapeo -> una ENTREGA por regla y destino (en la misma transacción) --> 200
worker (cada WORKER_CADA_SEG o al llegar algo):
   reclama entregas vencidas (UPDATE ... RETURNING, atómico) -> conector.enviar()
     2xx                      -> ok
     red, 408, 425, 429, 5xx  -> pendiente con espera = 30 s, 1 min, 2 min... (jitter, tope 1 h, Retry-After manda)
     400/401/403/404/410...   -> fallida (no se insiste: hay que arreglar la causa y reenviar)
     intentos agotados        -> fallida
   entregas "enviando" de un proceso que murió vuelven a la cola a los ENVIO_COLGADO_MIN minutos
```

Para no duplicar en los destinos cuando se reintenta: HTTP manda `Idempotency-Key` estable por entrega; Sheets
guarda esa clave en la columna A y la busca antes de agregar; HubSpot usa upsert por email; el email lleva
`Message-ID` estable (pero SMTP no tiene idempotencia real: un corte justo después de enviar puede duplicar).
Al tocar **Reenviar**: una fallida conserva su clave (si el destino la procesó a medias, no duplica); una que ya
había salido bien recibe una clave nueva, porque la idea es mandarla otra vez (ej. borraron la fila).

### Firmas soportadas (`firma:` en cada origen)

| Esquema | Proveedores | Encabezado |
|---|---|---|
| `hmac` | Sitio propio, WordPress, cualquiera que firme con HMAC (configurable: encabezado, sha256/sha1/sha512, hex/base64, prefijo, hora opcional) | `X-Firma` (o el que se configure) |
| `github` | GitHub, Meta (WhatsApp/Instagram) | `X-Hub-Signature-256: sha256=...` |
| `stripe` | Stripe | `Stripe-Signature: t=...,v1=...` |
| `shopify` | Shopify | `X-Shopify-Hmac-Sha256` |
| `woocommerce` | WooCommerce | `X-WC-Webhook-Signature` |
| `slack` | Slack Events API (responde solo el `url_verification`) | `X-Slack-Signature` + timestamp |
| `standard` | Standard Webhooks: Svix, Resend, Clerk y otros | `webhook-id`, `webhook-timestamp`, `webhook-signature` |
| `mercadopago` | Mercado Pago | `x-signature` + `x-request-id` |
| `token` | Telegram (`secret_token`), o n8n/Make/Zapier cuando no pueden firmar | un secreto fijo en un encabezado |

Siempre sobre el cuerpo crudo, comparación en tiempo constante y, cuando el esquema trae hora, 5 minutos de
tolerancia contra reenvíos. Mercado Pago: `ts` en segundos o en milisegundos, y `data.id` tal cual o en minúsculas.
Standard Webhooks: el secreto vale con o sin `whsec_` y sin el `=` final.

Si el secreto parece mal copiado (una clave de API de Stripe en vez del `whsec_`, un token `xoxb-` de Slack, el
Access Token de Mercado Pago, comillas, etc.), al arrancar y en cada webhook rechazado el log dice la variable y el
valor que va, sin mostrar el secreto. Ejemplo: `Origen 'pagos': SECRETO_STRIPE es una clave de API de Stripe
(sk_...). Va el 'Signing secret' del endpoint (...), que empieza con whsec_: SECRETO_STRIPE=whsec_...`

## Reglas (`reglas.yaml`)

```yaml
origenes:
  tienda: {firma: shopify, secreto_env: SECRETO_SHOPIFY}
destinos:
  telegram_duenio: {tipo: telegram, chat_id: "123456789"}       # token en TELEGRAM_TOKEN
reglas:
  - nombre: venta_grande_aviso
    origen: tienda
    filtro:                                   # todas (Y); "alguno:" = al menos una (O)
      - {campo: financial_status, op: "==", valor: paid}
      - {campo: total_price, op: ">=", valor: 100000}
    mapeo:
      texto: "Pedido {{order_number}} de {{customer.first_name|defecto:un cliente}} por {{total_price}}"
    destinos: [telegram_duenio]
```

- Operadores: `==`, `!=`, `>`, `>=`, `<`, `<=`, `contiene`, `no_contiene`, `empieza`, `en`, `no_en`, `existe`,
  `no_existe`. Compara números aunque vengan como texto (`"100.00" == 100`) y texto sin mayúsculas.
- Rutas: `customer.email`, `line_items.0.title`, y `$encabezados.x-github-event`, `$evento.id`,
  `$evento.recibido` para datos del pedido HTTP.
- Filtros de plantilla: `texto`, `numero`, `entero`, `mayus`, `minus`, `recortar:N`, `defecto:valor`, `json`,
  `fecha_local` (ISO, Unix en segundos o en milisegundos, a la `ZONA_HORARIA`), `cantidad`. Si el valor es solo
  `{{...}}`, conserva el tipo. `numero` y `entero` dan vacío (null) con texto que no es número, `NaN` o `Infinity`.
- Fechas sin zona horaria se toman como UTC. Ojo con WooCommerce: `date_created` viene en la hora de la tienda sin
  zona; usar `date_created_gmt`.
- Sin mapeo, se manda el cuerpo tal cual. Sin Jinja ni `eval`: una plantilla no puede ejecutar código.
- Se valida al arrancar: una clave mal escrita, un destino inexistente o un filtro desconocido frenan el inicio
  con un mensaje claro. Los secretos nunca van en el YAML, solo el nombre de la variable del `.env`.
- Qué espera cada destino del mapeo: Slack y Telegram `texto`; email `asunto` y `cuerpo` (y `para` opcional);
  Sheets las claves de `columnas`; HubSpot propiedades del contacto (`email` obligatorio, `firstname`,
  `phone`...); HTTP cualquier JSON.

## Instalar y configurar

1. `python -m venv .venv` e instalar `requirements.txt` (Python 3.11 o más nuevo; probado con 3.12).
2. Copiar `.env.example` a `.env` y completar. Cada variable está comentada. Las importantes:
   - `ADMIN_CLAVE`: clave del panel y de la API (12+ caracteres).
   - `SIMULAR_DESTINOS`: `si` para probar sin cuentas; `no` en producción.
   - Los secretos de cada origen y las credenciales de cada destino que nombre `reglas.yaml`. Al arrancar se
     avisa en el log qué variables faltan.
3. Editar `reglas.yaml` con los orígenes, destinos y reglas del cliente.
4. Cargar en cada proveedor la URL `https://<dominio>/webhooks/<origen>` y el secreto.

Credenciales de cada destino:

- **Slack**: crear una app, activar Incoming Webhooks y copiar la URL (`https://hooks.slack.com/services/...`).
- **Telegram**: token de @BotFather; el `chat_id` sale de mandarle un mensaje al bot y mirar `getUpdates`.
- **Google Sheets**: cuenta de servicio en Google Cloud con la API de Sheets activada, JSON fuera del repo
  (`GOOGLE_CREDENCIALES=ruta`), y compartir la planilla con el email de la cuenta de servicio como editor.
- **HubSpot**: app privada con permisos `crm.objects.contacts.read` y `.write`.
- **Email**: SMTP del proveedor de correo (587 STARTTLS o 465 SSL). Con Gmail, contraseña de aplicación.

## Pruebas

```bash
.venv/Scripts/python.exe -m pytest
```

247 pruebas, sin internet ni cuentas (los destinos se reemplazan por `httpx.MockTransport` y un SMTP falso):

- `test_firmas.py`: cada esquema: firmas falsas, hora vencida, encabezados raros o no ASCII, rotación de secreto.
- `test_firmas_oficiales.py`: firmas contra fuentes oficiales, con la URL en cada prueba. Vector oficial (secreto +
  cuerpo + firma publicados): GitHub, Shopify, Slack, Standard Webhooks y HMAC genérico (RFC 4231 y 2202). Solo
  código de referencia oficial, sin vector publicado: Stripe, Mercado Pago y WooCommerce. También los mensajes de
  secreto mal copiado.
- `test_reglas.py`: validación del YAML, operadores, mapeo, tipos, acentos, fechas, escape para Slack,
  plantillas que intentan ejecutar código.
- `test_cola.py`: backoff, Retry-After, dead-letter, reclamo atómico con hilos, entregas colgadas, reenvío, purga.
- `test_conectores.py`: cada destino con respuestas buenas, errores reintentables y definitivos, que los tokens
  no aparezcan en los errores, Sheets sin filas duplicadas, inyección de encabezados en el email.
- `test_app.py`: endpoints, panel con clave y CSRF, límite de intentos, tamaño máximo, duplicados, seguridad.
- `test_revision.py`: los bugs de la revisión (NaN/Infinity, JSON muy anidado, fechas en milisegundos, ids
  largos, entregas colgadas sin intentos, reenvío de entregas ya enviadas, base de Docker fuera del volumen).

## Desplegar

- **Render / Railway / Fly.io**: usa el `Procfile`. Montar un **disco persistente** y apuntar `BASE_DATOS` ahí
  (la base es la cola: si se borra en cada deploy se pierden las entregas pendientes).
- **Docker**: `docker build -t conector .` y
  `docker run -p 8000:8000 --env-file .env -e BASE_DATOS=/datos/conector.db -v conector-datos:/datos conector`
  (el `-e` asegura que la cola quede en el volumen aunque el `.env` traiga otro `BASE_DATOS`).
- **VPS**: `uvicorn conector.app:crear_app_por_defecto --factory --host 127.0.0.1 --port 8000` detrás de Nginx con
  HTTPS, como servicio de systemd.
- **Una sola instancia** (`--workers 1`): el worker de la cola corre dentro del proceso. El reclamo atómico
  aguanta varios procesos contra la misma base, pero SQLite no es para varios servidores: para eso, PostgreSQL.
- Si el hosting duerme el servicio sin tráfico, poner `WORKER_EN_SERVIDOR=no` y un cron que llame a
  `POST /api/procesar` cada minuto.
- Monitoreo: `GET /salud` devuelve las fallidas; conviene una alerta si sube.

## Estructura

```
conector/
  config.py       variables de entorno y validación
  firmas.py       verificar (y firmar, para pruebas) cada esquema
  reglas.py       reglas.yaml: validación, filtros y mapeo
  almacen.py      SQLite: eventos, entregas (la cola) e intentos
  conectores.py   HTTP, Slack, Telegram, Sheets, email y HubSpot (una interfaz, un intento por llamada)
  procesador.py   recibir un webhook y procesar la cola (reintentos, backoff, dead-letter)
  simuladores.py  destinos falsos para demo, pruebas y SIMULAR_DESTINOS=si
  tiempo.py       reloj (UTC en la base, hora local solo para mostrar)
  app.py          FastAPI: webhooks, panel, API y worker
reglas.yaml       ejemplo: tienda + pagos + formulario
demo.py           demo de 1 minuto
enviar_webhook.py manda un webhook firmado a un conector corriendo
tests/            pruebas (pytest)
APRENDIZAJE.md    lo investigado de cada API, trampas y lo que no se pudo confirmar
```

## CÓMO ADAPTARLO A UN CLIENTE

| # | Qué hacer | Dónde | Tiempo |
|---|---|---|---|
| 1 | Anotar qué herramientas manda avisos (orígenes) y a cuáles hay que mandar (destinos); pedir un ejemplo real de cada webhook | con el cliente | 30 min |
| 2 | Orígenes: elegir el esquema de firma de cada uno (tabla de arriba); si es un sistema propio, `hmac` con hora y pasarle cómo firmar (`firmas.firmar`) | `reglas.yaml` | 15-30 min |
| 3 | Destinos y credenciales | `reglas.yaml` + `.env` | 30-60 min |
| 4 | Reglas: filtros y mapeo con los campos reales del ejemplo; probar con `enviar_webhook.py` y `SIMULAR_DESTINOS=si` | `reglas.yaml`, `ejemplos/` | 1-2 h |
| 5 | Un destino que no está (Pipedrive, Notion, Airtable, Trello...): copiar `HubSpot` o `HTTPGenerico`, un intento por llamada, `ErrorEnvio` con `reintentable` bien puesto; sumarlo a `TIPOS_DESTINO` y a `crear_conector` | `conector/conectores.py`, `conector/reglas.py` | 1-3 h |
| 6 | Si un aviso no trae los datos (Mercado Pago, algunos CRM), consultar la API del origen antes de mapear: hacerlo en un destino HTTP propio o usar el plano específico | `conector/procesador.py` | 1-2 h |
| 7 | Reintentos por destino (`max_intentos`) y retención (`DIAS_RETENCION`) según el volumen | `reglas.yaml`, `.env` | 10 min |
| 8 | Pruebas con los webhooks reales del cliente (copiar sus ejemplos a `tests/`) | `tests/` | 30-60 min |
| 9 | Deploy con HTTPS y disco persistente; cargar las URLs en cada proveedor; mandar un evento real de cada origen | ver "Desplegar" | 30-60 min |
| 10 | Mostrarle el panel: dónde ver fallidas y cómo reenviar | `/admin` | 15 min |

Total típico: **4-10 horas** según cuántos destinos nuevos haya que escribir.

Antes de entregar: `pytest`, `SIMULAR_DESTINOS=no`, un evento real por origen, revisar `/admin/fallidas` y
que `.env` y `datos/` no estén en el repositorio.

## Qué preguntarle al cliente

1. ¿Qué herramientas usa hoy y qué tiene que pasar cuando ocurre algo en cada una? (un ejemplo concreto: "entra
   un pedido pagado → planilla + aviso + ERP").
2. ¿Cuántos eventos por mes, más o menos? ¿Hoy lo hace con Zapier/Make/n8n? ¿Cuánto paga?
3. ¿Esas herramientas mandan webhooks? ¿Firmados? ¿Me puede pasar un ejemplo real (sin datos sensibles)?
4. ¿Los destinos tienen API (ERP, CRM)? ¿Hay documentación y una cuenta de prueba?
5. Si un destino está caído, ¿cuánto se puede esperar? ¿Qué pasa si un aviso llega dos veces?
6. ¿Quién va a mirar las fallidas y reenviar? ¿Por dónde quiere enterarse si algo falla?
7. ¿Dónde se va a alojar (hosting propio, VPS, Render...) y con qué dominio?
8. ¿Necesita cambiar las reglas él mismo seguido? (si sí, quizás le conviene n8n/Make y yo armo los flujos).

## Qué se probó y qué no

- Probado: 247 pruebas automáticas, `demo.py`, instalación limpia desde cero y el servidor real con uvicorn
  (webhook firmado, duplicado, firma falsa, origen sin secreto, panel, API y reenvío).
- Firmas comprobadas con vectores oficiales: GitHub, Shopify, Slack, Standard Webhooks y HMAC genérico. Stripe,
  Mercado Pago y WooCommerce no publican vector: se contrastaron con el código de referencia de sus SDK o de su
  fuente (eso encontró que Mercado Pago puede mandar `ts` en milisegundos). Meta usa el cálculo de GitHub, sin
  vector propio. Una revisión aparte volvió a contrastar encabezados, firmas, límites y precios con
  la documentación vigente (ver "Verificado en la revisión" en `APRENDIZAJE.md`).
- No se construyó ni se corrió la imagen de Docker.
- **No se probó con cuentas reales**: Shopify, Stripe, WooCommerce, Slack, Telegram, Google Sheets, HubSpot y
  SMTP se probaron contra simuladores armados con el formato de la documentación. Lo que no se pudo confirmar en
  la documentación está listado en `APRENDIZAJE.md` (por ejemplo, si las rutas `/crm/v3/` de HubSpot siguen
  vigentes frente a las nuevas con fecha, o el código HTTP exacto del control de flujo de Telegram).

## Licencia

MIT - markbackend. Hecho con ayuda de herramientas de IA, revisado y probado.
