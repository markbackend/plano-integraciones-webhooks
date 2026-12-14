"""Firmas contra fuentes externas al plano, sin cuentas reales y sin instalar nada (solo la librería estándar).

Dos niveles, y se dice cuál es cuál (ESTADO.json y README):

  VECTOR OFICIAL      secreto + cuerpo + firma publicados por el proveedor (doc o pruebas de su SDK oficial).
                      Si el plano acepta el vector y rechaza la versión alterada, el esquema quedó verificado.
  REFERENCIA OFICIAL  no hay vector publicado: se reprodujo a mano el código de referencia oficial (pruebas del
                      SDK o código fuente) para cubrir formatos y casos borde. Útil, pero NO cuenta como verificado.

Esquemas con vector oficial: github, shopify, slack, standard, hmac (vectores de los RFC de HMAC).
Solo referencia: stripe, mercadopago, woocommerce. Meta usa el cálculo de github pero no publica vector propio.
token no firma (compara texto): se prueba el formato que pide Telegram.
"""

import base64
import hashlib
import hmac
import json
import logging
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from conector.app import armar_servicios, crear_app
from conector.config import Config
from conector.firmas import _clave_standard, firmar, manifest_mercadopago, problema_secreto, verificar
from tests.conftest import ENTORNO, RAIZ, armar, enviar


def _en(t: int, segundos: float = 0) -> datetime:
    return datetime.fromtimestamp(t + segundos, timezone.utc)


def _alterar(firma: str) -> str:
    return firma[:-2] + ("AA" if not firma.endswith("AA") else "BB")


# ============================================================================== VECTORES OFICIALES
def test_github_vector_de_su_documentacion():
    # https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries
    # (sección "Testing the webhook payload validation")
    secreto, cuerpo = "It's a Secret to Everybody", b"Hello, World!"
    firma = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
    ahora = datetime(2026, 12, 14, tzinfo=timezone.utc)
    assert verificar("github", cuerpo, {"x-hub-signature-256": firma}, secreto, ahora).ok
    assert firmar("github", cuerpo, secreto, 0) == {"X-Hub-Signature-256": firma}
    assert not verificar("github", cuerpo, {"x-hub-signature-256": firma[:-1] + "f"}, secreto, ahora).ok
    assert not verificar("github", b"Hello, World", {"x-hub-signature-256": firma}, secreto, ahora).ok
    assert not verificar("github", cuerpo, {"x-hub-signature-256": firma.removeprefix("sha256=")}, secreto, ahora).ok


def test_shopify_vector_de_las_pruebas_de_su_sdk_oficial():
    # https://github.com/Shopify/shopify-app-js/blob/main/packages/apps/shopify-api/lib/webhooks/__tests__/validate.test.ts
    # (rawBody '{"foo": "bar"}', hmac esperado) con apiSecretKey 'test_secret_key' de
    # https://github.com/Shopify/shopify-app-js/blob/main/packages/apps/shopify-api/lib/__tests__/test-config.ts
    secreto, cuerpo = "test_secret_key", b'{"foo": "bar"}'
    firma = "B23tXN681gZ0qIWNRrgtzBE9XSDo5yaUu6wfmhu3a7g="
    ahora = datetime(2026, 12, 14, tzinfo=timezone.utc)
    assert verificar("shopify", cuerpo, {"x-shopify-hmac-sha256": firma}, secreto, ahora).ok
    assert firmar("shopify", cuerpo, secreto, 0) == {"X-Shopify-Hmac-Sha256": firma}
    assert not verificar("shopify", cuerpo, {"x-shopify-hmac-sha256": _alterar(firma)}, secreto, ahora).ok
    # Cuerpo crudo: el mismo JSON re-serializado (sin el espacio) ya no verifica.
    reserializado = json.dumps(json.loads(cuerpo), separators=(",", ":")).encode()
    assert not verificar("shopify", reserializado, {"x-shopify-hmac-sha256": firma}, secreto, ahora).ok
    # Codificación: Shopify manda base64; el mismo HMAC en hex no se acepta.
    en_hex = base64.b64decode(firma).hex()
    assert not verificar("shopify", cuerpo, {"x-shopify-hmac-sha256": en_hex}, secreto, ahora).ok


SLACK_CUERPO = (
    b"token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V"
    b"&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text="
    b"&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRs"
    b"kXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c")
SLACK_H = {"x-slack-request-timestamp": "1531420618",
           "x-slack-signature": "v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503"}
SLACK_SECRETO = "8f742231b10e8888abcd99yyyzzz85a5"


def test_slack_vector_de_su_documentacion_alterado_y_tolerancia():
    # https://docs.slack.dev/authentication/verifying-requests-from-slack (ejemplo paso a paso)
    assert verificar("slack", SLACK_CUERPO, SLACK_H, SLACK_SECRETO, _en(1531420618)).ok
    assert firmar("slack", SLACK_CUERPO, SLACK_SECRETO, 1531420618) == {
        "X-Slack-Request-Timestamp": "1531420618", "X-Slack-Signature": SLACK_H["x-slack-signature"]}
    alterada = {**SLACK_H, "x-slack-signature": SLACK_H["x-slack-signature"][:-1] + "4"}
    assert not verificar("slack", SLACK_CUERPO, alterada, SLACK_SECRETO, _en(1531420618)).ok
    assert not verificar("slack", SLACK_CUERPO + b"x", SLACK_H, SLACK_SECRETO, _en(1531420618)).ok
    # Slack: rechazar si la hora difiere más de 5 minutos (en los dos sentidos).
    assert verificar("slack", SLACK_CUERPO, SLACK_H, SLACK_SECRETO, _en(1531420618, 300)).ok
    assert not verificar("slack", SLACK_CUERPO, SLACK_H, SLACK_SECRETO, _en(1531420618, 301)).ok
    assert not verificar("slack", SLACK_CUERPO, SLACK_H, SLACK_SECRETO, _en(1531420618, -301)).ok


# Standard Webhooks: https://github.com/standard-webhooks/standard-webhooks/blob/main/libraries/python/tests/test_webhooks.py
# (test_sign_function y PayloadForTesting). Es la misma que usa Svix.
SW_SECRETO = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
SW_CUERPO = b'{"test": 2432232314}'
SW_FIRMA = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
SW_T = 1614265330


def _sw(firma=SW_FIRMA, t=SW_T):
    return {"webhook-id": "msg_p5jXN8AQM9LWM0D4loKWxJek", "webhook-timestamp": str(t), "webhook-signature": firma}


def test_standard_webhooks_vector_oficial_firmar_y_alterado():
    ahora = _en(SW_T)
    assert verificar("standard", SW_CUERPO, _sw(), SW_SECRETO, ahora).ok
    assert firmar("standard", SW_CUERPO, SW_SECRETO, SW_T, id_mensaje="msg_p5jXN8AQM9LWM0D4loKWxJek") == _sw()
    # La firma alterada de test_invalid_signature_raises_error (termina en OA= en vez de OE=).
    assert not verificar("standard", SW_CUERPO, _sw("v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OA="),
                         SW_SECRETO, ahora).ok
    assert not verificar("standard", SW_CUERPO + b" ", _sw(), SW_SECRETO, ahora).ok


def test_standard_webhooks_secreto_con_y_sin_prefijo_y_sin_relleno():
    # test_signature_verification_with_and_without_prefix y ..._with_unpadded_secret: el secreto vale con o sin
    # "whsec_" y con el base64 sin el "=" final. Antes el plano rechazaba el secreto sin relleno (diferencia
    # encontrada contra la librería oficial).
    assert verificar("standard", SW_CUERPO, _sw(), SW_SECRETO.removeprefix("whsec_"), _en(SW_T)).ok
    for sin_relleno in ("MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaS", "MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSwBr"):
        con_relleno = sin_relleno + "=" * (-len(sin_relleno) % 4)
        assert _clave_standard(sin_relleno) == base64.b64decode(con_relleno)
        h = firmar("standard", SW_CUERPO, con_relleno, SW_T, id_mensaje="msg_p5jXN8AQM9LWM0D4loKWxJek")
        h = {k.lower(): v for k, v in h.items()}
        for secreto in (sin_relleno, "whsec_" + sin_relleno, con_relleno):
            assert verificar("standard", SW_CUERPO, h, secreto, _en(SW_T)).ok
    assert _clave_standard("whsec_") is None  # vacío: no se firma con una clave vacía


def test_standard_webhooks_varias_firmas_versiones_y_malformadas():
    # test_multi_sig_payload_is_valid, test_malformed_signatures_are_skipped y
    # test_valid_signature_with_unknown_version_fails de la librería oficial.
    otra = "v1,Ceo5qEr07ixe2NLpvHk3FH9bwy/WavXrAFQ/9tdO6mc="
    varias = " ".join([otra, "v2,Ceo5qEr07ixe2NLpvHk3FH9bwy/WavXrAFQ/9tdO6mc=", SW_FIRMA, otra])
    assert verificar("standard", SW_CUERPO, _sw(varias), SW_SECRETO, _en(SW_T)).ok
    malformadas = " ".join(["v1", "v1,not-base64!", "v1,a,b", SW_FIRMA])
    assert verificar("standard", SW_CUERPO, _sw(malformadas), SW_SECRETO, _en(SW_T)).ok
    assert not verificar("standard", SW_CUERPO, _sw("v2," + SW_FIRMA[3:]), SW_SECRETO, _en(SW_T)).ok


def test_standard_webhooks_tolerancia_5_minutos_en_los_dos_sentidos():
    # test_old_timestamp_fails / test_new_timestamp_fails: TOLERANCE = 5 minutos.
    assert verificar("standard", SW_CUERPO, _sw(), SW_SECRETO, _en(SW_T, 300)).ok
    assert verificar("standard", SW_CUERPO, _sw(), SW_SECRETO, _en(SW_T, -300)).ok
    assert not verificar("standard", SW_CUERPO, _sw(), SW_SECRETO, _en(SW_T, 301)).ok
    assert not verificar("standard", SW_CUERPO, _sw(), SW_SECRETO, _en(SW_T, -301)).ok


# HMAC genérico: vectores de los RFC de HMAC (caso 2, clave "Jefe").
# SHA-256 y SHA-512: https://www.rfc-editor.org/rfc/rfc4231#section-4.3
# SHA-1:             https://www.rfc-editor.org/rfc/rfc2202#section-3
RFC_CLAVE, RFC_DATOS = "Jefe", b"what do ya want for nothing?"
RFC = {
    "sha256": "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    "sha512": "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
              "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
    "sha1": "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
}


@pytest.mark.parametrize("algoritmo", list(RFC))
@pytest.mark.parametrize("codificacion", ["hex", "base64"])
@pytest.mark.parametrize("prefijo", ["", "sha=", "v1="])
def test_hmac_generico_vectores_rfc(algoritmo, codificacion, prefijo):
    esperado = RFC[algoritmo] if codificacion == "hex" else base64.b64encode(bytes.fromhex(RFC[algoritmo])).decode()
    op = {"encabezado": "X-Signature", "algoritmo": algoritmo, "codificacion": codificacion, "prefijo": prefijo}
    ahora = datetime(2026, 12, 14, tzinfo=timezone.utc)
    assert verificar("hmac", RFC_DATOS, {"x-signature": prefijo + esperado}, RFC_CLAVE, ahora, op).ok
    assert firmar("hmac", RFC_DATOS, RFC_CLAVE, 0, op) == {"X-Signature": prefijo + esperado}
    assert not verificar("hmac", RFC_DATOS, {"x-signature": prefijo + _alterar(esperado)}, RFC_CLAVE, ahora, op).ok
    otra = "base64" if codificacion == "hex" else "hex"
    assert not verificar("hmac", RFC_DATOS, {"x-signature": prefijo + esperado}, RFC_CLAVE, ahora,
                         {**op, "codificacion": otra}).ok


# ============================================================================== REFERENCIA OFICIAL (sin vector)
# Stripe no publica un vector: sus SDK generan la firma en cada prueba. Se reproduce generate_header de
# https://github.com/stripe/stripe-python/blob/master/tests/test_webhook.py y los casos de
# https://github.com/stripe/stripe-node/blob/master/test/Webhook.spec.ts
def _stripe_header(payload: bytes, secreto: str, t: int, esquema="v1") -> str:
    firma = hmac.new(secreto.encode(), f"{t}.".encode() + payload, hashlib.sha256).hexdigest()
    return f"t={t},{esquema}={firma}"


def test_stripe_referencia_header_metadatos_varias_firmas_y_cuerpo():
    secreto, t = "whsec_test_secret", 1765700000
    cuerpo = b'{\n  "id": "evt_test_webhook",\n  "object": "event"\n}'
    ahora = _en(t)
    h = _stripe_header(cuerpo, secreto, t)
    assert verificar("stripe", cuerpo, {"stripe-signature": h}, secreto, ahora).ok
    assert firmar("stripe", cuerpo, secreto, t) == {"Stripe-Signature": h}
    # El secreto whsec_ se usa entero como clave (no se decodifica como en Standard Webhooks).
    assert not verificar("stripe", cuerpo, {"stripe-signature": h}, secreto.removeprefix("whsec_"), ahora).ok
    # Encabezado con metadatos de depuración que agregan las versiones nuevas (secret=, destination=, payload=).
    con_meta = h + ",secret=whsec_*******cret,destination=we_example,payload=141b998e"
    assert verificar("stripe", cuerpo, {"stripe-signature": con_meta}, secreto, ahora).ok
    # Una firma mala más una buena (rotación de secreto): alcanza con una.
    assert verificar("stripe", cuerpo, {"stripe-signature": h + ",v1=bad_signature"}, secreto, ahora).ok
    # Solo esquema v0 o cuerpo con un espacio de más: rechazado.
    assert not verificar("stripe", cuerpo, {"stripe-signature": _stripe_header(cuerpo, secreto, t, "v0")},
                         secreto, ahora).ok
    assert not verificar("stripe", cuerpo + b" ", {"stripe-signature": h}, secreto, ahora).ok
    # Tolerancia de los SDK: 300 s.
    assert verificar("stripe", cuerpo, {"stripe-signature": h}, secreto, _en(t, 300)).ok
    assert not verificar("stripe", cuerpo, {"stripe-signature": h}, secreto, _en(t, 301)).ok


# Mercado Pago: la doc ya no muestra el manifest (usa el SDK). Se reproduce compute_hash y las constantes de
# https://github.com/mercadopago/sdk-python/blob/master/tests/test_webhook_signature_validator.py
# (iguales en sdk-java). Sin vector publicado: la firma se calcula con ese código de referencia.
MP_SECRETO = "your_secret_key_here"
MP_REQUEST_ID = "2066ca19-c6f1-498a-be75-1923005edd06"
MP_DATA_ID_RAW, MP_DATA_ID_LOWER = "ORD01JQ4S4KY8HWQ6NA5PXB65B3D3", "ord01jq4s4ky8hwq6na5pxb65b3d3"
MP_TS = "1742505638683"  # 13 dígitos: milisegundos


def _mp_hash(data_id, request_id, ts, secret=MP_SECRETO):
    parts = []
    if data_id:
        parts.append(f"id:{data_id}")
    if request_id:
        parts.append(f"request-id:{request_id}")
    parts.append(f"ts:{ts}")
    manifest = ";".join(parts) + ";"
    return hmac.new(secret.encode("utf-8"), manifest.encode("utf-8"), hashlib.sha256).hexdigest()


def _mp(data_id=MP_DATA_ID_LOWER, request_id=MP_REQUEST_ID, ts=MP_TS, consulta_id=None, ahora=None, extra=""):
    h = {"x-signature": f"ts={ts},v1={_mp_hash(data_id, request_id, ts)}{extra}"}
    if request_id:
        h["x-request-id"] = request_id
    consulta = {"data.id": consulta_id if consulta_id is not None else (data_id or "")}
    ahora = ahora or _en(int(ts[:10]))
    return verificar("mercadopago", b"{}", h, MP_SECRETO, ahora, consulta=consulta)


def test_mercadopago_referencia_ts_en_milisegundos():
    # Antes el plano rechazaba todo ts de 13 dígitos (diferencia encontrada contra las pruebas del SDK oficial).
    assert _mp().ok
    assert not _mp(ahora=_en(1742505638, 400)).ok  # la tolerancia se mide igual, en segundos
    assert _mp(ts="1742505638").ok  # también en segundos, como el ejemplo de la doc (ts=1704908010)


def test_mercadopago_referencia_data_id_en_mayusculas_tal_cual_o_en_minusculas():
    # El SDK firma data.id tal cual; la doc pedía pasarlo a minúsculas. Se aceptan las dos formas.
    assert _mp(data_id=MP_DATA_ID_RAW).ok
    assert _mp(data_id=MP_DATA_ID_LOWER, consulta_id=MP_DATA_ID_RAW).ok
    assert manifest_mercadopago(MP_DATA_ID_RAW, MP_REQUEST_ID, MP_TS).startswith(f"id:{MP_DATA_ID_LOWER};")


def test_mercadopago_referencia_campos_ausentes_versiones_y_alterada():
    assert _mp(data_id=None, consulta_id="").ok  # sin data.id: se omite el par id:
    assert _mp(request_id=None).ok  # sin x-request-id: se omite request-id:
    assert _mp(data_id=None, request_id=None, consulta_id="").ok
    assert _mp(extra=",v2=aaaa").ok  # supported versions: con v1 y v2 se usa v1
    h = {"x-signature": f"ts={MP_TS},v2={_mp_hash(MP_DATA_ID_LOWER, MP_REQUEST_ID, MP_TS)}",
         "x-request-id": MP_REQUEST_ID}
    assert not verificar("mercadopago", b"{}", h, MP_SECRETO, _en(1742505638),
                         consulta={"data.id": MP_DATA_ID_LOWER}).ok
    bueno = _mp_hash(MP_DATA_ID_LOWER, MP_REQUEST_ID, MP_TS)
    h = {"x-signature": f"ts={MP_TS},v1={bueno[:-2]}00", "x-request-id": MP_REQUEST_ID}
    assert not verificar("mercadopago", b"{}", h, MP_SECRETO, _en(1742505638),
                         consulta={"data.id": MP_DATA_ID_LOWER}).ok
    assert not _mp(consulta_id="otro-id").ok


def test_woocommerce_referencia_codigo_fuente():
    # WC_Webhook::generate_signature, https://github.com/woocommerce/woocommerce/blob/trunk/plugins/woocommerce/includes/class-wc-webhook.php
    #   base64_encode( hash_hmac( 'sha256', $payload, wp_specialchars_decode( $secret, ENT_QUOTES ), true ) )
    # Sin vector publicado. El ping que manda WooCommerce al crear el webhook es "webhook_id=<id>" (form).
    secreto, cuerpo = "clave-woo", b"webhook_id=15"
    firma = base64.b64encode(hmac.new(secreto.encode(), cuerpo, hashlib.sha256).digest()).decode()
    ahora = datetime(2026, 12, 14, tzinfo=timezone.utc)
    assert verificar("woocommerce", cuerpo, {"x-wc-webhook-signature": firma}, secreto, ahora).ok
    assert not verificar("woocommerce", cuerpo, {"x-wc-webhook-signature": _alterar(firma)}, secreto, ahora).ok
    assert not verificar("woocommerce", cuerpo, {"x-wc-webhook-signature": base64.b64decode(firma).hex()},
                         secreto, ahora).ok


# ============================================================================== errores de configuración
@pytest.mark.parametrize("esquema, secreto, debe_decir", [
    ("stripe", "sk_live_abc123", "STRIPE_X=whsec_..."),
    ("stripe", "otra-cosa", "STRIPE_X=whsec_..."),
    ("standard", "whsec_%%%no-base64", "STRIPE_X=whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"),
    ("standard", "whpk_clave-publica", "STRIPE_X=whsec_..."),
    ("slack", "xoxb-123-456", "Signing Secret"),
    ("shopify", "shpat_abc", "shpss_"),
    ("mercadopago", "APP_USR-123-abc", "Clave secreta"),
    ("token", "123456:ABC-token_del_bot", "secrets.token_urlsafe(32)"),
    ("token", "con espacios y ñ", "secrets.token_urlsafe(32)"),
    ("github", '"comillas"', "STRIPE_X=valor, sin comillas"),
    ("github", "", "agregar la línea STRIPE_X="),
])
def test_problema_secreto_dice_el_arreglo_exacto_sin_mostrar_el_secreto(esquema, secreto, debe_decir):
    texto = problema_secreto(esquema, secreto, "STRIPE_X")
    assert debe_decir in texto
    if len(secreto) > 8:
        assert secreto not in texto


@pytest.mark.parametrize("esquema, secreto", [
    ("stripe", "whsec_abc"), ("standard", SW_SECRETO), ("standard", "MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaS"),
    ("slack", SLACK_SECRETO), ("shopify", "shpss_abc"), ("mercadopago", "a" * 64), ("github", "cualquiera"),
    ("token", "Abc_123-xyz"), ("hmac", "cualquier cosa"), ("woocommerce", "clave"),
])
def test_problema_secreto_no_molesta_con_secretos_bien_puestos(esquema, secreto):
    assert problema_secreto(esquema, secreto, "X") == ""
    # token con otro encabezado (n8n, Make): no aplica la regla de Telegram
    assert problema_secreto("token", "con espacios", "X", {"encabezado": "X-Clave"}) == ""


def test_al_arrancar_se_avisa_el_secreto_mal_copiado(tmp_path, caplog):
    e = {**ENTORNO, "BASE_DATOS": str(tmp_path / "x.db"), "REGLAS": str(RAIZ / "reglas.yaml"),
         "SECRETO_STRIPE": "sk_test_1234567890", "SIMULAR_DESTINOS": "si"}
    caplog.set_level(logging.ERROR, logger="conector")
    s = armar_servicios(Config.desde_entorno(e))
    s.http.close()
    assert "SECRETO_STRIPE es una clave de API de Stripe" in caplog.text
    assert "SECRETO_STRIPE=whsec_..." in caplog.text
    assert "sk_test_1234567890" not in caplog.text


def test_webhook_rechazado_por_secreto_mal_copiado_lo_explica_en_el_log(tmp_path, caplog):
    s, sim, reloj = armar(tmp_path, {"SECRETO_STRIPE": "sk_test_1234567890"})
    caplog.set_level(logging.WARNING, logger="conector")
    with TestClient(crear_app(s, worker=False)) as c:
        c.s, c.sim, c.reloj = s, sim, reloj
        r = enviar(c, "pagos", {"id": "evt_1", "type": "x"}, secreto="whsec_lo_que_manda_stripe")
    assert r.status_code == 401
    assert "SECRETO_STRIPE=whsec_..." in caplog.text
