"""Firmas de webhooks: cada esquema acepta lo bueno y rechaza lo adulterado, viejo o mal formado."""

import base64
import hashlib
import hmac
from datetime import datetime, timezone

import pytest

from conector.firmas import ESQUEMAS, firma_saliente, firmar, verificar

AHORA = datetime(2026, 11, 28, 15, 0, tzinfo=timezone.utc)
T = int(AHORA.timestamp())
CUERPO = '{"id": 1, "nombre": "José Ñandú"}'.encode()
SECRETOS = {"standard": "whsec_" + base64.b64encode(b"clave-de-24-bytes-minimo!").decode()}
OPCIONES = {"hmac": {"encabezado": "X-Firma", "encabezado_tiempo": "X-Firma-Tiempo"}}


def _secreto(esquema):
    return SECRETOS.get(esquema, "secreto-de-prueba")


def _h(esquema, cuerpo=CUERPO, momento=T, secreto=None):
    return {k.lower(): v for k, v in firmar(esquema, cuerpo, secreto or _secreto(esquema), momento,
                                            OPCIONES.get(esquema), data_id="123").items()}


def _ok(esquema, h, cuerpo=CUERPO, secreto=None, consulta=None):
    return verificar(esquema, cuerpo, h, secreto or _secreto(esquema), AHORA, OPCIONES.get(esquema),
                     consulta if consulta is not None else {"data.id": "123"}).ok


@pytest.mark.parametrize("esquema", ESQUEMAS)
def test_cada_esquema_acepta_firma_correcta(esquema):
    assert _ok(esquema, _h(esquema))


@pytest.mark.parametrize("esquema", [e for e in ESQUEMAS if e not in ("token", "mercadopago")])
def test_cuerpo_adulterado_se_rechaza(esquema):
    # token y mercadopago no firman el cuerpo (MP firma solo id, request-id y hora): por eso con MP hay que
    # consultar el pago a su API y no confiar en el cuerpo (README).
    assert not _ok(esquema, _h(esquema), cuerpo=CUERPO.replace(b"1", b"2"))


@pytest.mark.parametrize("esquema", ESQUEMAS)
def test_otro_secreto_se_rechaza(esquema):
    otro = "whsec_" + base64.b64encode(b"otra-clave-distinta-1234").decode() if esquema == "standard" else "otro"
    assert not _ok(esquema, _h(esquema, secreto=otro))


@pytest.mark.parametrize("esquema", ESQUEMAS)
def test_sin_encabezados_o_sin_secreto_se_rechaza(esquema):
    assert not _ok(esquema, {})
    assert not verificar(esquema, CUERPO, _h(esquema), "", AHORA, OPCIONES.get(esquema)).ok


@pytest.mark.parametrize("esquema", ["stripe", "slack", "standard", "mercadopago", "hmac"])
def test_hora_vieja_se_rechaza_contra_reenvios(esquema):
    viejo = _h(esquema, momento=T - 301)
    assert not _ok(esquema, viejo)
    assert _ok(esquema, _h(esquema, momento=T - 299))


@pytest.mark.parametrize("esquema", ESQUEMAS)
def test_encabezado_con_caracteres_raros_no_rompe(esquema):
    h = {k: "ñ€\u0000" + v for k, v in _h(esquema).items()}
    assert not _ok(esquema, h)  # sin TypeError de compare_digest con str no ASCII


def test_slack_ejemplo_oficial_de_su_documentacion():
    cuerpo = (b"token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V"
              b"&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text="
              b"&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRs"
              b"kXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c")
    h = {"x-slack-request-timestamp": "1531420618",
         "x-slack-signature": "v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503"}
    ahora = datetime.fromtimestamp(1531420618, timezone.utc)
    assert verificar("slack", cuerpo, h, "8f742231b10e8888abcd99yyyzzz85a5", ahora).ok


def test_standard_webhooks_vector_de_las_librerias_oficiales():
    h = {"webhook-id": "msg_p5jXN8AQM9LWM0D4loKWxJek", "webhook-timestamp": "1614265330",
         "webhook-signature": "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="}
    ahora = datetime.fromtimestamp(1614265330, timezone.utc)
    assert verificar("standard", b'{"test": 2432232314}', h, "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw", ahora).ok
    # Con varias firmas separadas por espacio (rotación de secreto), alcanza con que una coincida.
    h["webhook-signature"] = "v1,Zm9vYmFy v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
    assert verificar("standard", b'{"test": 2432232314}', h, "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw", ahora).ok


def test_stripe_varios_v1_y_entradas_extra_en_cualquier_orden():
    buena = hmac.new(b"whsec_x", f"{T}.".encode() + CUERPO, hashlib.sha256).hexdigest()
    h = {"stripe-signature": f"v0=abc,v1=deadbeef,t={T},v1={buena},secret=debug"}
    assert verificar("stripe", CUERPO, h, "whsec_x", AHORA).ok
    h = {"stripe-signature": f"t={T},v0={buena}"}  # v0 no se acepta
    assert not verificar("stripe", CUERPO, h, "whsec_x", AHORA).ok


def test_github_sirve_para_meta_con_prefijo_sha256():
    h = {"x-hub-signature-256": "sha256=" + hmac.new(b"app", CUERPO, hashlib.sha256).hexdigest()}
    assert verificar("github", CUERPO, h, "app", AHORA).ok
    h = {"x-hub-signature-256": hmac.new(b"app", CUERPO, hashlib.sha256).hexdigest()}  # sin prefijo
    assert not verificar("github", CUERPO, h, "app", AHORA).ok


def test_hmac_generico_configurable_base64_sha1_y_prefijo():
    op = {"encabezado": "X-Signature", "algoritmo": "sha1", "codificacion": "base64", "prefijo": "sha1="}
    h = {k.lower(): v for k, v in firmar("hmac", CUERPO, "s", T, op).items()}
    assert h["x-signature"].startswith("sha1=")
    assert verificar("hmac", CUERPO, h, "s", AHORA, op).ok
    assert not verificar("hmac", CUERPO, h, "s", AHORA, {**op, "algoritmo": "sha256"}).ok


def test_mercadopago_data_id_alfanumerico_en_minusculas():
    h = {k.lower(): v for k, v in firmar("mercadopago", b"{}", "mp", T, data_id="abc123").items()}
    assert verificar("mercadopago", b"{}", h, "mp", AHORA, consulta={"data.id": "ABC123"}).ok
    assert not verificar("mercadopago", b"{}", h, "mp", AHORA, consulta={"data.id": "999"}).ok


def test_standard_con_secreto_que_no_es_base64():
    assert verificar("standard", CUERPO, _h("standard"), "whsec_%%%no-base64", AHORA).motivo.startswith("el secreto")


def test_esquema_desconocido():
    assert not verificar("inventado", CUERPO, {}, "s", AHORA).ok
    with pytest.raises(ValueError):
        firmar("inventado", CUERPO, "s", T)


def test_firma_saliente_verificable_por_el_destino():
    f = firma_saliente(CUERPO, "erp", T)
    t, v1 = (p.split("=", 1)[1] for p in f.split(","))
    assert hmac.compare_digest(v1, hmac.new(b"erp", f"{t}.".encode() + CUERPO, hashlib.sha256).hexdigest())
