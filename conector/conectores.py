"""Conectores de destino: HTTP genérico, Slack, Telegram, Google Sheets, email (SMTP) y HubSpot (CRM).

Todos cumplen la misma interfaz: `enviar(datos, clave) -> Envio` hace UN intento y, si falla, lanza ErrorEnvio
diciendo si conviene reintentar y cuánto esperar (Retry-After). Los reintentos los maneja la cola (procesador.py),
así un destino caído no deja un hilo durmiendo y el reintento sobrevive a un reinicio del servidor.

`clave` es estable por entrega (la misma en cada reintento): se usa como Idempotency-Key en HTTP, como primera
columna en Sheets (para no duplicar filas) y como Message-ID en el email.

Ningún mensaje de error incluye tokens: el de Telegram viaja en la URL y se borra de cualquier texto.
"""

from __future__ import annotations

import hashlib
import json
import re
import smtplib
import ssl
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import parsedate_to_datetime
from typing import Any, Callable, Protocol
from urllib.parse import quote, urlsplit

import httpx

from .config import Config
from .firmas import firma_saliente
from .reglas import Destino

REINTENTABLES = {408, 425, 429, 500, 502, 503, 504}
USER_AGENT = "conector-webhooks/1.0"
MAX_TEXTO_TELEGRAM = 4096
MAX_RESPUESTA = 500


class ErrorEnvio(Exception):
    def __init__(self, mensaje: str, reintentable: bool = True, status: int | None = None,
                 espera: float | None = None):
        super().__init__(mensaje)
        self.reintentable, self.status, self.espera = reintentable, status, espera


@dataclass
class Envio:
    status: int | None
    respuesta: str = ""


class Conector(Protocol):
    tipo: str

    def enviar(self, datos: dict, clave: str) -> Envio: ...


# ------------------------------------------------------------------------------------------ ayudas HTTP
def retry_after(valor: str | None, ahora: datetime | None = None) -> float | None:
    """Retry-After en segundos ('120') o fecha HTTP ('Wed, 21 Oct 2026 07:28:00 GMT'). RFC 9110 §10.2.3."""
    if not valor:
        return None
    valor = valor.strip()
    if valor.isdigit():
        return float(valor)
    try:
        fecha = parsedate_to_datetime(valor)
    except (TypeError, ValueError):
        return None
    if fecha.tzinfo is None:
        fecha = fecha.replace(tzinfo=timezone.utc)
    return max(0.0, (fecha - (ahora or datetime.now(timezone.utc))).total_seconds())


def _resumen(r: httpx.Response) -> str:
    return r.text[:MAX_RESPUESTA].replace("\n", " ")


def verificar_respuesta(r: httpx.Response, servicio: str) -> Envio:
    if 200 <= r.status_code < 300:
        return Envio(r.status_code, _resumen(r))
    reintentable = r.status_code in REINTENTABLES
    detalle = _resumen(r)
    if r.status_code == 410:
        detalle += " (410: el destino pide que no se le mande más; revisar la URL)"
    raise ErrorEnvio(f"{servicio} respondió {r.status_code}: {detalle}", reintentable=reintentable,
                     status=r.status_code, espera=retry_after(r.headers.get("Retry-After")))


def _pedir(http: httpx.Client, servicio: str, metodo: str, url: str, timeout: float,
           ocultar: tuple[str, ...] = (), **kw) -> httpx.Response:
    try:
        return http.request(metodo, url, timeout=timeout, **kw)
    except httpx.TimeoutException:
        raise ErrorEnvio(f"{servicio}: no respondió a tiempo ({timeout:g} s)") from None
    except httpx.HTTPError as e:
        mensaje = f"{servicio}: error de conexión ({type(e).__name__}: {e})"
        for secreto in ocultar:
            if secreto:
                mensaje = mensaje.replace(secreto, "***")
        raise ErrorEnvio(mensaje) from None


def validar_url(url: str, nombre: str) -> str:
    partes = urlsplit(url)
    if partes.scheme not in ("http", "https") or not partes.hostname:
        raise ErrorEnvio(f"{nombre}: URL inválida (solo http/https)", reintentable=False)
    return url


# ------------------------------------------------------------------------------------------ HTTP genérico
class HTTPGenerico:
    """Cualquier API o webhook: ERP del cliente, n8n, Make, Zapier (Catch Hook), otro backend."""

    tipo = "http"

    def __init__(self, nombre: str, d: Destino, url: str, http: httpx.Client, encabezados_env: dict[str, str],
                 secreto_firma: str = "", reloj: Callable[[], datetime] | None = None):
        if not url:
            raise ErrorEnvio(f"{nombre}: falta la URL (variable {d.url_env})", reintentable=False)
        self.nombre, self.d, self.url, self.http = nombre, d, validar_url(url, nombre), http
        self.encabezados = {**d.encabezados, **encabezados_env}
        self.secreto_firma = secreto_firma
        self.reloj = reloj or (lambda: datetime.now(timezone.utc))

    def enviar(self, datos: dict, clave: str) -> Envio:
        cuerpo = json.dumps(datos, ensure_ascii=False, separators=(",", ":")).encode()
        h = {"Content-Type": "application/json; charset=utf-8", "User-Agent": USER_AGENT,
             "Idempotency-Key": clave, **self.encabezados}
        if self.secreto_firma:
            h["X-Firma"] = firma_saliente(cuerpo, self.secreto_firma, int(self.reloj().timestamp()))
        r = _pedir(self.http, self.nombre, self.d.metodo, self.url, self.d.timeout_segundos,
                   ocultar=tuple(self.encabezados.values()), content=cuerpo, headers=h)
        return verificar_respuesta(r, self.nombre)


# ------------------------------------------------------------------------------------------ Slack
def escapar_slack(texto: str) -> str:
    """Slack pide escapar &, < y > en el texto (si no, '<' arma enlaces o menciones)."""
    return texto.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class Slack:
    """Incoming webhook: POST JSON con 'text' (obligatorio) y opcional 'blocks'. 1 mensaje/s por canal."""

    tipo = "slack"

    def __init__(self, nombre: str, d: Destino, url: str, http: httpx.Client):
        if not url:
            raise ErrorEnvio(f"{nombre}: falta la URL del webhook de Slack ({d.url_env})", reintentable=False)
        self.nombre, self.d, self.url, self.http = nombre, d, validar_url(url, nombre), http

    def enviar(self, datos: dict, clave: str) -> Envio:
        texto = datos.get("text") or datos.get("texto")
        if not texto:
            raise ErrorEnvio(f"{self.nombre}: el mapeo no generó 'texto'", reintentable=False)
        cuerpo: dict[str, Any] = {"text": str(texto)}
        if isinstance(datos.get("blocks"), list):
            cuerpo["blocks"] = datos["blocks"]
        r = _pedir(self.http, self.nombre, "POST", self.url, self.d.timeout_segundos, ocultar=(self.url,),
                   json=cuerpo, headers={"User-Agent": USER_AGENT})
        return verificar_respuesta(r, self.nombre)


# ------------------------------------------------------------------------------------------ Telegram
class Telegram:
    """Bot API sendMessage. Texto plano (sin parse_mode): un '*' o '<' del webhook no rompe el mensaje."""

    tipo = "telegram"

    def __init__(self, nombre: str, d: Destino, token: str, http: httpx.Client,
                 url_base: str = "https://api.telegram.org"):
        if not token:
            raise ErrorEnvio(f"{nombre}: falta el token del bot ({d.token_env or 'TELEGRAM_TOKEN'})",
                             reintentable=False)
        self.nombre, self.d, self.token, self.http = nombre, d, token, http
        self.url = f"{url_base.rstrip('/')}/bot{token}/sendMessage"

    def enviar(self, datos: dict, clave: str) -> Envio:
        texto = str(datos.get("texto") or datos.get("text") or "").strip()
        if not texto:
            raise ErrorEnvio(f"{self.nombre}: el mapeo no generó 'texto'", reintentable=False)
        if len(texto) > MAX_TEXTO_TELEGRAM:
            texto = texto[: MAX_TEXTO_TELEGRAM - 1] + "…"
        chat_id = str(datos.get("chat_id") or self.d.chat_id)
        r = _pedir(self.http, self.nombre, "POST", self.url, self.d.timeout_segundos, ocultar=(self.token,),
                   json={"chat_id": chat_id, "text": texto}, headers={"User-Agent": USER_AGENT})
        try:
            cuerpo = r.json()
        except ValueError:
            cuerpo = {}
        if r.status_code == 200 and cuerpo.get("ok") is True:
            mensaje_id = (cuerpo.get("result") or {}).get("message_id")
            return Envio(200, f"message_id={mensaje_id}")
        descripcion = str(cuerpo.get("description") or _resumen(r)).replace(self.token, "***")
        espera = (cuerpo.get("parameters") or {}).get("retry_after")  # control de flujo (doc oficial)
        reintentable = r.status_code in REINTENTABLES or espera is not None
        raise ErrorEnvio(f"{self.nombre}: Telegram respondió {r.status_code}: {descripcion}",
                         reintentable=reintentable, status=r.status_code,
                         espera=float(espera) if isinstance(espera, (int, float)) else None)


# ------------------------------------------------------------------------------------------ Google Sheets
def celda(valor: Any) -> Any:
    """Valor seguro para la planilla. RAW ya evita fórmulas; el apóstrofo protege si se exporta a CSV/Excel.
    No se tocan números ni teléfonos como '+5491158973378' (con RAW el apóstrofo quedaría visible)."""
    if valor is None:
        return ""
    if isinstance(valor, bool):
        return "sí" if valor else "no"
    if isinstance(valor, (int, float)):
        return valor
    if isinstance(valor, (dict, list)):
        valor = json.dumps(valor, ensure_ascii=False)
    texto = str(valor)
    if texto[:1] in ("=", "@") or (texto[:1] in ("+", "-") and not re.fullmatch(r"[+-][\d\s().,-]*", texto)):
        return "'" + texto
    return texto


def token_cuenta_de_servicio(ruta_json: str) -> Callable[[], str]:
    """Token de Google con la librería oficial google-auth (se renueva solo al vencer, dura ~1 h)."""
    from google.auth.transport.requests import Request  # noqa: PLC0415 - solo si se usa Sheets
    from google.oauth2 import service_account  # noqa: PLC0415

    credenciales = service_account.Credentials.from_service_account_file(
        ruta_json, scopes=["https://www.googleapis.com/auth/spreadsheets"])

    def obtener() -> str:
        if not credenciales.valid:
            credenciales.refresh(Request())
        return credenciales.token

    return obtener


class Sheets:
    """Una fila por entrega con values.append en modo RAW. Columna A = clave de la entrega: antes de agregar se
    busca, así un reintento después de un corte no duplica la fila (append no es idempotente)."""

    tipo = "sheets"

    def __init__(self, nombre: str, d: Destino, planilla_id: str, obtener_token: Callable[[], str],
                 http: httpx.Client, url_base: str = "https://sheets.googleapis.com"):
        if not planilla_id:
            raise ErrorEnvio(f"{nombre}: falta el id de la planilla ({d.planilla_id_env})", reintentable=False)
        if not re.fullmatch(r"[A-Za-z0-9_-]{10,100}", planilla_id):
            raise ErrorEnvio(f"{nombre}: el id de la planilla no parece válido", reintentable=False)
        self.nombre, self.d, self.http, self.obtener_token = nombre, d, http, obtener_token
        self.base = f"{url_base.rstrip('/')}/v4/spreadsheets/{planilla_id}/values"
        self.hoja = "'" + d.hoja.replace("'", "''") + "'"

    def _rango(self, celdas: str) -> str:
        return quote(f"{self.hoja}!{celdas}", safe="")

    def enviar(self, datos: dict, clave: str) -> Envio:
        try:
            token = self.obtener_token()
        except Exception as e:  # noqa: BLE001 - credenciales rotas o Google caído
            raise ErrorEnvio(f"{self.nombre}: no se pudo obtener el token de Google ({type(e).__name__})") from None
        h = {"Authorization": f"Bearer {token}", "User-Agent": USER_AGENT}
        t = self.d.timeout_segundos
        r = _pedir(self.http, self.nombre, "GET", f"{self.base}/{self._rango('A:A')}", t, headers=h)
        if r.status_code == 404:
            raise ErrorEnvio(f"{self.nombre}: no existe la planilla o la hoja '{self.d.hoja}'", reintentable=False,
                             status=404)
        verificar_respuesta(r, self.nombre)
        try:
            columna = r.json().get("values") or []
        except ValueError:
            raise ErrorEnvio(f"{self.nombre}: Google respondió algo que no es JSON") from None
        if any(fila and str(fila[0]) == clave for fila in columna):
            return Envio(200, "la fila ya estaba (reintento sin duplicar)")
        params = {"valueInputOption": "RAW", "insertDataOption": "INSERT_ROWS"}
        filas = []
        if not columna:  # hoja vacía: primero los encabezados
            filas.append(["clave", *self.d.columnas])
        filas.append([clave, *[celda(datos.get(c)) for c in self.d.columnas]])
        r = _pedir(self.http, self.nombre, "POST", f"{self.base}/{self._rango('A1')}:append", t,
                   params=params, json={"values": filas}, headers=h)
        verificar_respuesta(r, self.nombre)
        return Envio(r.status_code, "fila agregada")


# ------------------------------------------------------------------------------------------ Email (SMTP)
class FabricaSMTP(Protocol):
    def __call__(self, host: str, puerto: int, seguridad: str, timeout: float) -> Any: ...


def smtp_real(host: str, puerto: int, seguridad: str, timeout: float):
    contexto = ssl.create_default_context()
    if seguridad == "ssl":
        return smtplib.SMTP_SSL(host, puerto, timeout=timeout, context=contexto)
    servidor = smtplib.SMTP(host, puerto, timeout=timeout)
    if seguridad == "starttls":
        servidor.starttls(context=contexto)
        servidor.ehlo()
    return servidor


def _linea(texto: Any, maximo: int = 200) -> str:
    """Una sola línea: sin \\r ni \\n (inyección de encabezados)."""
    return re.sub(r"[\r\n]+", " ", str(texto or "")).strip()[:maximo]


class Email:
    """Texto plano por SMTP (STARTTLS en 587 o SSL en 465). Sin idempotencia real: un corte justo después de
    enviar puede duplicar el mail en el reintento (el Message-ID es estable para que el cliente de correo lo note)."""

    tipo = "email"

    def __init__(self, nombre: str, d: Destino, c: Config, fabrica: FabricaSMTP = smtp_real):
        if not c.smtp_host or not c.smtp_remitente:
            raise ErrorEnvio(f"{nombre}: faltan SMTP_HOST o SMTP_REMITENTE en el .env", reintentable=False)
        self.nombre, self.d, self.c, self.fabrica = nombre, d, c, fabrica

    def enviar(self, datos: dict, clave: str) -> Envio:
        para = datos.get("para") or self.d.para
        para = [para] if isinstance(para, str) else list(para)
        para = [_linea(p, 254) for p in para if p and re.fullmatch(r"[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+", str(p))]
        if not para:
            raise ErrorEnvio(f"{self.nombre}: no hay destinatarios válidos", reintentable=False)
        m = EmailMessage()
        m["From"] = self.c.smtp_remitente
        m["To"] = ", ".join(para)
        m["Subject"] = _linea(datos.get("asunto") or "Aviso del conector")
        m["Message-ID"] = f"<{hashlib.sha256(clave.encode()).hexdigest()[:32]}@conector-webhooks>"
        m.set_content(str(datos.get("cuerpo") or datos.get("texto") or ""))
        try:
            servidor = self.fabrica(self.c.smtp_host, self.c.smtp_puerto, self.c.smtp_seguridad,
                                    self.d.timeout_segundos)
            try:
                if self.c.smtp_usuario:
                    servidor.login(self.c.smtp_usuario, self.c.smtp_clave)
                servidor.send_message(m)
            finally:
                try:
                    servidor.quit()
                except Exception:  # noqa: BLE001 - la conexión ya puede estar cerrada
                    pass
        except smtplib.SMTPAuthenticationError:
            raise ErrorEnvio(f"{self.nombre}: usuario o clave SMTP incorrectos", reintentable=False) from None
        except smtplib.SMTPRecipientsRefused:
            raise ErrorEnvio(f"{self.nombre}: el servidor rechazó los destinatarios", reintentable=False) from None
        except smtplib.SMTPResponseException as e:
            # 4xx = temporal (reintentar), 5xx = definitivo
            raise ErrorEnvio(f"{self.nombre}: SMTP respondió {e.smtp_code}", reintentable=400 <= e.smtp_code < 500,
                             status=e.smtp_code) from None
        except (smtplib.SMTPException, OSError) as e:
            raise ErrorEnvio(f"{self.nombre}: error de conexión SMTP ({type(e).__name__})") from None
        return Envio(250, f"enviado a {len(para)} destinatario(s)")


# ------------------------------------------------------------------------------------------ HubSpot (CRM)
class HubSpot:
    """Contacto por email con batch/upsert (idProperty=email): crea o actualiza sin duplicar, así que un reintento
    es seguro. El mapeo da las propiedades: email, firstname, lastname, phone, company... Los valores vacíos no se
    mandan (un "" borraría lo que ya tenía el contacto)."""

    tipo = "hubspot"

    def __init__(self, nombre: str, d: Destino, token: str, http: httpx.Client, url_base: str):
        if not token:
            raise ErrorEnvio(f"{nombre}: falta el token de HubSpot ({d.token_env or 'HUBSPOT_TOKEN'})",
                             reintentable=False)
        self.nombre, self.d, self.http = nombre, d, http
        self.url = f"{validar_url(url_base, nombre).rstrip('/')}/crm/v3/objects/contacts/batch/upsert"
        self.h = {"Authorization": f"Bearer {token}", "User-Agent": USER_AGENT}
        self.token = token

    def enviar(self, datos: dict, clave: str) -> Envio:
        props = {k: (v if isinstance(v, (int, float)) else str(v)) for k, v in datos.items()
                 if v not in (None, "") and not isinstance(v, (dict, list))}
        email = str(props.get("email") or "").strip().lower()
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            raise ErrorEnvio(f"{self.nombre}: el contacto no tiene un email válido", reintentable=False)
        props["email"] = email
        r = _pedir(self.http, self.nombre, "POST", self.url, self.d.timeout_segundos, ocultar=(self.token,),
                   json={"inputs": [{"idProperty": "email", "id": email, "properties": props}]}, headers=self.h)
        verificar_respuesta(r, self.nombre)
        try:
            resultados = r.json().get("results") or []
        except ValueError:
            resultados = []
        contacto = str(resultados[0].get("id")) if resultados and resultados[0].get("id") else "?"
        return Envio(r.status_code, f"contacto {contacto}")


# ------------------------------------------------------------------------------------------ fábrica
URL_SIMULADA = "https://simulado.local/{nombre}"


def crear_conector(nombre: str, d: Destino, c: Config, http: httpx.Client, fabrica_smtp: FabricaSMTP = smtp_real,
                   token_google: Callable[[], str] | None = None,
                   reloj: Callable[[], datetime] | None = None) -> Conector:
    """Arma el conector de un destino. En modo simulado completa con valores falsos lo que falte del .env."""
    sim = c.simular_destinos

    def valor(env: str, falso: str) -> str:
        return c.valor(env) or (falso if sim else "")

    if d.tipo == "http":
        extra = {k: c.valor(v) for k, v in d.encabezados_env.items() if c.valor(v)}
        return HTTPGenerico(nombre, d, valor(d.url_env, URL_SIMULADA.format(nombre=nombre)), http, extra,
                            c.valor(d.firmar_con_env), reloj)
    if d.tipo == "slack":
        return Slack(nombre, d, valor(d.url_env, "https://hooks.slack.com/services/T000/B000/simulado"), http)
    if d.tipo == "telegram":
        token = c.valor(d.token_env) or c.telegram_token or ("123456:simulado" if sim else "")
        return Telegram(nombre, d, token, http)
    if d.tipo == "sheets":
        if token_google is None:
            if c.google_credenciales:
                token_google = token_cuenta_de_servicio(c.google_credenciales)
            elif sim:
                token_google = lambda: "token-simulado"  # noqa: E731
            else:
                raise ErrorEnvio(f"{nombre}: falta GOOGLE_CREDENCIALES (JSON de la cuenta de servicio)",
                                 reintentable=False)
        return Sheets(nombre, d, valor(d.planilla_id_env, "planilla-simulada-0001"), token_google, http)
    if d.tipo == "email":
        if sim and not c.smtp_host:
            c = Config(**{**c.__dict__, "smtp_host": "smtp.simulado.local",
                          "smtp_remitente": c.smtp_remitente or "conector@simulado.local"})
        return Email(nombre, d, c, fabrica_smtp)
    if d.tipo == "hubspot":
        token = c.valor(d.token_env) or c.hubspot_token or ("pat-simulado" if sim else "")
        return HubSpot(nombre, d, token, http, c.hubspot_url)
    raise ErrorEnvio(f"tipo de destino desconocido: {d.tipo}", reintentable=False)


def medir() -> Callable[[], int]:
    inicio = time.perf_counter()
    return lambda: int((time.perf_counter() - inicio) * 1000)
