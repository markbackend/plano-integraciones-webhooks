"""Verificación de la firma de cada webhook entrante.

Reglas (guía, tema 04): siempre sobre el cuerpo CRUDO (bytes, tal como llegó), comparación en tiempo constante
con hmac.compare_digest sobre bytes, y hora con tolerancia cuando el esquema la trae (contra reenvíos).

Esquemas (el campo `firma:` de cada origen en reglas.yaml):

  hmac         Genérico configurable: encabezado, algoritmo (sha256/sha1/sha512), hex o base64, prefijo
               opcional ("sha256=") y, si se indica `encabezado_tiempo`, mensaje "{t}.{cuerpo}" con tolerancia.
  github       X-Hub-Signature-256: sha256=<hex>                         (también sirve para Meta/WhatsApp)
  stripe       Stripe-Signature: t=<unix>,v1=<hex de "{t}.{cuerpo}">     (puede traer varios v1)
  shopify      X-Shopify-Hmac-Sha256: <base64>
  woocommerce  X-WC-Webhook-Signature: <base64>
  slack        X-Slack-Signature: v0=<hex de "v0:{ts}:{cuerpo}">  +  X-Slack-Request-Timestamp
  standard     Standard Webhooks (Svix, Resend, Clerk...): webhook-id, webhook-timestamp y
               webhook-signature: "v1,<base64 de '{id}.{ts}.{cuerpo}'>" (lista separada por espacios);
               el secreto "whsec_..." se decodifica de base64.
  mercadopago  x-signature: ts=<unix>,v1=<hex> sobre "id:<data.id>;request-id:<x-request-id>;ts:<ts>;"
               (ts puede venir en segundos o en milisegundos: las pruebas de los SDK oficiales usan 13 dígitos)
  token        Un secreto fijo en un encabezado (Telegram: X-Telegram-Bot-Api-Secret-Token; n8n/Make/Zapier
               cuando no pueden firmar).

Cada esquema tiene también su función para FIRMAR: la usan las pruebas, la demo y el simulador, y sirve para
explicarle al cliente qué tiene que calcular su sistema si es propio.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Mapping

ESQUEMAS = ("hmac", "github", "stripe", "shopify", "woocommerce", "slack", "standard", "mercadopago", "token")
ALGORITMOS = {"sha256": hashlib.sha256, "sha1": hashlib.sha1, "sha512": hashlib.sha512}
TOLERANCIA_POR_DEFECTO = 300  # segundos (Stripe, Slack y Standard Webhooks usan 5 minutos)


@dataclass(frozen=True)
class Resultado:
    ok: bool
    motivo: str = ""


VALIDA = Resultado(True)


def _no(motivo: str) -> Resultado:
    return Resultado(False, motivo)


def _hmac(clave: bytes, datos: bytes, algoritmo: str = "sha256") -> bytes:
    return hmac.new(clave, datos, ALGORITMOS[algoritmo]).digest()


def _iguales(recibida: str | None, esperada: str) -> bool:
    if not recibida:
        return False
    # Bytes: compare_digest con un str no ASCII lanza TypeError (sería un 500 provocado por un atacante).
    return hmac.compare_digest(recibida.strip().encode("utf-8", "replace"), esperada.encode())


def _hora_valida(t: str | None, ahora: datetime, tolerancia: int) -> bool:
    if not t or not t.isdigit() or len(t) > 12:
        return False
    return abs(ahora.timestamp() - int(t)) <= tolerancia


def _pares(texto: str, separador: str = ",") -> list[tuple[str, str]]:
    """'t=1,v1=a,v1=b' -> [('t','1'), ('v1','a'), ('v1','b')] (conserva repetidos)."""
    pares = []
    for parte in texto.split(separador):
        clave, igual, valor = parte.strip().partition("=")
        if igual:
            pares.append((clave.strip(), valor.strip()))
    return pares


def _codificar(digest: bytes, codificacion: str) -> str:
    return base64.b64encode(digest).decode() if codificacion == "base64" else digest.hex()


def _clave_standard(secreto: str) -> bytes | None:
    # Las librerías oficiales aceptan el base64 con o sin el relleno "=" final (algunos paneles lo recortan).
    b64 = secreto.removeprefix("whsec_")
    try:
        return base64.b64decode(b64 + "=" * (-len(b64) % 4), validate=True) or None
    except (binascii.Error, ValueError):
        return None


def _segundos(t: str | None) -> str | None:
    """Mercado Pago: ts en milisegundos (13 dígitos) -> segundos, para medir la tolerancia. El manifest usa el ts
    tal cual llegó."""
    return t[:-3] if t and t.isdigit() and len(t) == 13 else t


# --------------------------------------------------------------------------------------------- secretos
_TELEGRAM_SECRETO = re.compile(r"[A-Za-z0-9_-]{1,256}")
_GENERAR = 'generar uno con: python -c "import secrets; print(secrets.token_urlsafe(32))"'


def problema_secreto(esquema: str, secreto: str, variable: str = "el secreto",
                     opciones: Mapping | None = None) -> str:
    """Errores típicos al copiar el secreto de un proveedor, con el arreglo exacto. "" = no se ve nada raro.
    Nunca incluye el valor del secreto (el mensaje va al log)."""
    v = variable
    if not secreto:
        return f"falta {v} en el .env: agregar la línea {v}=<secreto que muestra el proveedor>"
    if secreto[:1] in "'\"" and secreto[-1:] == secreto[:1] and len(secreto) > 1:
        return f"{v} tiene comillas incluidas: escribir {v}=valor, sin comillas alrededor"
    if esquema == "stripe" and not secreto.startswith("whsec_"):
        if secreto.startswith(("sk_", "rk_", "pk_")):
            return (f"{v} es una clave de API de Stripe ({secreto[:3]}...). Va el 'Signing secret' del endpoint "
                    f"(Workbench > Webhooks > el endpoint > Signing secret, o el que imprime 'stripe listen'), "
                    f"que empieza con whsec_: {v}=whsec_...")
        return f"{v} tiene que ser el 'Signing secret' del endpoint de Stripe, que empieza con whsec_: {v}=whsec_..."
    if esquema == "standard":
        if secreto.startswith("whpk_"):
            return (f"{v} es una clave pública (whpk_, firma v1a ed25519), que este conector no verifica: en el "
                    f"proveedor usar la firma simétrica y copiar el secreto que empieza con whsec_: {v}=whsec_...")
        if _clave_standard(secreto) is None:
            return (f"{v} no es un secreto de Standard Webhooks: copiar el valor completo del proveedor, que empieza "
                    f"con whsec_ y sigue en base64 (ej. {v}=whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw)")
    if esquema == "slack" and secreto.startswith("xox"):
        return (f"{v} es un token de Slack ({secreto[:5]}...). Va el 'Signing Secret' de la app "
                f"(api.slack.com/apps > la app > Basic Information > App Credentials > Signing Secret, "
                f"32 caracteres): {v}=<Signing Secret>")
    if esquema == "shopify" and secreto.startswith(("shpat_", "shpca_", "shppa_")):
        return (f"{v} es un token de acceso de Shopify ({secreto[:6]}...). Va el client secret de la app (empieza "
                f"con shpss_) o, si el webhook se creó en el admin, la clave de Configuración > Notificaciones > "
                f"Webhooks ('Tus webhooks se firmarán con ...'): {v}=<esa clave>")
    if esquema == "mercadopago" and secreto.startswith(("APP_USR-", "TEST-")):
        return (f"{v} es el Access Token o la Public Key de Mercado Pago. Va la 'Clave secreta' de Tus integraciones "
                f"> la aplicación > Webhooks > Configurar notificaciones: {v}=<clave secreta>")
    if esquema == "token":
        nombre = str((opciones or {}).get("encabezado") or "X-Telegram-Bot-Api-Secret-Token").lower()
        if nombre == "x-telegram-bot-api-secret-token" and not _TELEGRAM_SECRETO.fullmatch(secreto):
            if re.fullmatch(r"\d+:[A-Za-z0-9_-]+", secreto):
                return (f"{v} es el token del bot de Telegram. Va un secret_token propio (el mismo que se pasa a "
                        f"setWebhook), solo letras, números, _ y -: {_GENERAR}")
            return (f"{v} no sirve como secret_token de Telegram: solo acepta 1 a 256 caracteres A-Z, a-z, 0-9, _ "
                    f"y -; {_GENERAR}")
    return ""


# --------------------------------------------------------------------------------------------- verificar
def verificar(esquema: str, cuerpo: bytes, encabezados: Mapping[str, str], secreto: str, ahora: datetime,
              opciones: Mapping | None = None, consulta: Mapping[str, str] | None = None) -> Resultado:
    """Devuelve Resultado(ok, motivo). `encabezados` con claves en minúsculas. Nunca lanza por datos raros."""
    if not secreto:
        return _no("el origen no tiene secreto configurado")
    op = dict(opciones or {})
    h = {k.lower(): v for k, v in encabezados.items()}
    tolerancia = int(op.get("tolerancia_segundos") or TOLERANCIA_POR_DEFECTO)
    clave = secreto.encode()

    if esquema == "hmac":
        nombre = str(op.get("encabezado") or "X-Firma").lower()
        algoritmo = str(op.get("algoritmo") or "sha256")
        codificacion = str(op.get("codificacion") or "hex")
        prefijo = str(op.get("prefijo") or "")
        mensaje = cuerpo
        if op.get("encabezado_tiempo"):
            t = h.get(str(op["encabezado_tiempo"]).lower())
            if not _hora_valida(t, ahora, tolerancia):
                return _no("hora ausente o fuera de tolerancia")
            mensaje = f"{t}.".encode() + cuerpo
        esperada = prefijo + _codificar(_hmac(clave, mensaje, algoritmo), codificacion)
        return VALIDA if _iguales(h.get(nombre), esperada) else _no("firma no coincide")

    if esquema == "github":
        esperada = "sha256=" + _hmac(clave, cuerpo).hex()
        return VALIDA if _iguales(h.get("x-hub-signature-256"), esperada) else _no("firma no coincide")

    if esquema in ("shopify", "woocommerce"):
        nombre = "x-shopify-hmac-sha256" if esquema == "shopify" else "x-wc-webhook-signature"
        esperada = base64.b64encode(_hmac(clave, cuerpo)).decode()
        return VALIDA if _iguales(h.get(nombre), esperada) else _no("firma no coincide")

    if esquema == "stripe":
        pares = _pares(h.get("stripe-signature", ""))
        t = next((v for k, v in pares if k == "t"), None)
        if not _hora_valida(t, ahora, tolerancia):
            return _no("hora ausente o fuera de tolerancia")
        esperada = _hmac(clave, f"{t}.".encode() + cuerpo).hex()
        firmas = [v for k, v in pares if k == "v1"]  # durante una rotación de secreto llegan varias
        return VALIDA if any(_iguales(f, esperada) for f in firmas) else _no("firma no coincide")

    if esquema == "slack":
        t = h.get("x-slack-request-timestamp")
        if not _hora_valida(t, ahora, tolerancia):
            return _no("hora ausente o fuera de tolerancia")
        esperada = "v0=" + _hmac(clave, f"v0:{t}:".encode() + cuerpo).hex()
        return VALIDA if _iguales(h.get("x-slack-signature"), esperada) else _no("firma no coincide")

    if esquema == "standard":
        id_msj, t = h.get("webhook-id", ""), h.get("webhook-timestamp")
        if not id_msj:
            return _no("falta webhook-id")
        if not _hora_valida(t, ahora, tolerancia):
            return _no("hora ausente o fuera de tolerancia")
        clave_std = _clave_standard(secreto)
        if not clave_std:
            return _no("el secreto no es base64 válido (whsec_...): ver problema_secreto")
        esperada = base64.b64encode(_hmac(clave_std, f"{id_msj}.{t}.".encode() + cuerpo)).decode()
        for firma in h.get("webhook-signature", "").split():
            version, _, valor = firma.partition(",")
            if version == "v1" and _iguales(valor, esperada):
                return VALIDA
        return _no("firma no coincide")

    if esquema == "mercadopago":
        pares = {k.lower(): v for k, v in _pares(h.get("x-signature", ""))}
        t = pares.get("ts")
        if not _hora_valida(_segundos(t), ahora, tolerancia):
            return _no("hora ausente o fuera de tolerancia")
        data_id = str((consulta or {}).get("data.id", "")).strip()
        request_id = h.get("x-request-id", "").strip()
        # La doc pide data.id alfanumérico en minúsculas; los SDK oficiales lo firman tal cual llegó: se aceptan
        # las dos (las dos dependen del mismo secreto, no se abre nada).
        manifiestos = {manifest_mercadopago(data_id, request_id, t), _manifest_mp(data_id, request_id, t)}
        for manifiesto in manifiestos:
            if _iguales(pares.get("v1"), _hmac(clave, manifiesto.encode()).hex()):
                return VALIDA
        return _no("firma no coincide")

    if esquema == "token":
        nombre = str(op.get("encabezado") or "X-Telegram-Bot-Api-Secret-Token").lower()
        return VALIDA if _iguales(h.get(nombre), secreto) else _no("token no coincide")

    return _no(f"esquema de firma desconocido: {esquema}")


def manifest_mercadopago(data_id: str, request_id: str, ts: str) -> str:
    """Igual que plano-mercadopago-pagos/app/firma.py: data.id alfanumérico va en minúsculas; lo vacío se omite."""
    return _manifest_mp(data_id if data_id.isdigit() else data_id.lower(), request_id, ts)


def _manifest_mp(data_id: str, request_id: str, ts: str) -> str:
    """Manifest con data.id tal cual (como _build_manifest del SDK oficial mercadopago, webhook/validator.py)."""
    partes = []
    if data_id:
        partes.append(f"id:{data_id};")
    if request_id:
        partes.append(f"request-id:{request_id};")
    if ts:
        partes.append(f"ts:{ts};")
    return "".join(partes)


# --------------------------------------------------------------------------------------------- firmar
def firmar(esquema: str, cuerpo: bytes, secreto: str, momento: int, opciones: Mapping | None = None,
           id_mensaje: str = "msg_demo", data_id: str = "", request_id: str = "req-demo") -> dict[str, str]:
    """Encabezados que mandaría el proveedor (para pruebas, demo y para documentar el esquema 'hmac')."""
    op = dict(opciones or {})
    clave = secreto.encode()
    if esquema == "hmac":
        algoritmo = str(op.get("algoritmo") or "sha256")
        codificacion = str(op.get("codificacion") or "hex")
        mensaje = f"{momento}.".encode() + cuerpo if op.get("encabezado_tiempo") else cuerpo
        h = {str(op.get("encabezado") or "X-Firma"):
             str(op.get("prefijo") or "") + _codificar(_hmac(clave, mensaje, algoritmo), codificacion)}
        if op.get("encabezado_tiempo"):
            h[str(op["encabezado_tiempo"])] = str(momento)
        return h
    if esquema == "github":
        return {"X-Hub-Signature-256": "sha256=" + _hmac(clave, cuerpo).hex()}
    if esquema == "shopify":
        return {"X-Shopify-Hmac-Sha256": base64.b64encode(_hmac(clave, cuerpo)).decode()}
    if esquema == "woocommerce":
        return {"X-WC-Webhook-Signature": base64.b64encode(_hmac(clave, cuerpo)).decode()}
    if esquema == "stripe":
        return {"Stripe-Signature": f"t={momento},v1=" + _hmac(clave, f"{momento}.".encode() + cuerpo).hex()}
    if esquema == "slack":
        return {"X-Slack-Request-Timestamp": str(momento),
                "X-Slack-Signature": "v0=" + _hmac(clave, f"v0:{momento}:".encode() + cuerpo).hex()}
    if esquema == "standard":
        clave_std = _clave_standard(secreto) or b""
        firma = base64.b64encode(_hmac(clave_std, f"{id_mensaje}.{momento}.".encode() + cuerpo)).decode()
        return {"webhook-id": id_mensaje, "webhook-timestamp": str(momento), "webhook-signature": f"v1,{firma}"}
    if esquema == "mercadopago":
        ts = str(momento)
        v1 = _hmac(clave, manifest_mercadopago(data_id, request_id, ts).encode()).hex()
        return {"x-signature": f"ts={ts},v1={v1}", "x-request-id": request_id}
    if esquema == "token":
        return {str(op.get("encabezado") or "X-Telegram-Bot-Api-Secret-Token"): secreto}
    raise ValueError(f"esquema de firma desconocido: {esquema}")


def firma_saliente(cuerpo: bytes, secreto: str, momento: int) -> str:
    """Firma que este conector agrega a lo que MANDA a un destino HTTP (X-Firma: t=...,v1=...)."""
    return f"t={momento},v1=" + _hmac(secreto.encode(), f"{momento}.".encode() + cuerpo).hex()
