"""Cada conector contra su simulador: formato del pedido, errores reintentables o definitivos, idempotencia,
secretos fuera de los mensajes de error e inyección (fórmulas en Sheets, encabezados en email)."""

import hashlib
import hmac
import json
from datetime import datetime, timezone

import httpx
import pytest

from conector.conectores import ErrorEnvio, HTTPGenerico, Telegram, celda, crear_conector, retry_after
from conector.config import Config
from conector.reglas import Destino
from conector.simuladores import Simulador
from tests.conftest import ENTORNO


@pytest.fixture
def sim():
    return Simulador()


def _config(**extra):
    return Config.desde_entorno({**ENTORNO, **extra})


def _con(sim, tipo, config=None, **campos):
    defecto = {"http": {"url_env": "ERP_URL"}, "slack": {"url_env": "SLACK_WEBHOOK_VENTAS"},
               "telegram": {"chat_id": "99"}, "sheets": {"planilla_id_env": "SHEETS_ID", "columnas": ["a", "b"]},
               "email": {"para": ["ventas@ejemplo.com"]}, "hubspot": {}}[tipo]
    d = Destino(tipo=tipo, **{**defecto, **campos})
    return crear_conector("prueba", d, config or _config(), sim.cliente(), sim.fabrica_smtp, lambda: "tok")


# ------------------------------------------------------------------------------------------ HTTP
def test_http_manda_json_idempotency_key_encabezados_y_firma(sim):
    c = _con(sim, "http", encabezados={"X-Origen": "conector"}, encabezados_env={"Authorization": "ERP_AUTORIZACION"},
             firmar_con_env="ERP_SECRETO_FIRMA")
    assert c.enviar({"pedido": 1, "cliente": "José"}, "clave-1").status == 200
    p = sim.http[0]
    assert p["cuerpo"] == {"pedido": 1, "cliente": "José"}
    assert p["encabezados"]["idempotency-key"] == "clave-1"
    assert p["encabezados"]["authorization"] == "Bearer token-erp"
    assert p["encabezados"]["x-origen"] == "conector"
    t, v1 = (x.split("=", 1)[1] for x in p["encabezados"]["x-firma"].split(","))
    crudo = json.dumps(p["cuerpo"], ensure_ascii=False, separators=(",", ":")).encode()
    assert v1 == hmac.new(b"firma-erp", f"{t}.".encode() + crudo, hashlib.sha256).hexdigest()


def test_http_misma_clave_en_el_reintento_no_duplica_en_un_destino_idempotente(sim):
    c = _con(sim, "http")
    c.enviar({"x": 1}, "k")
    c.enviar({"x": 1}, "k")
    assert len(sim.http) == 1


@pytest.mark.parametrize("status, reintentable", [(400, False), (401, False), (403, False), (404, False),
                                                   (410, False), (422, False), (408, True), (429, True),
                                                   (500, True), (502, True), (503, True), (504, True)])
def test_http_clasifica_errores(sim, status, reintentable):
    sim.fallar("http", status=status)
    with pytest.raises(ErrorEnvio) as e:
        _con(sim, "http").enviar({}, "k")
    assert e.value.reintentable is reintentable and e.value.status == status


@pytest.mark.parametrize("falla", ["timeout", "red"])
def test_http_sin_respuesta_es_reintentable(sim, falla):
    sim.fallar("http", status=falla)
    with pytest.raises(ErrorEnvio) as e:
        _con(sim, "http").enviar({}, "k")
    assert e.value.reintentable


def test_http_no_sigue_redirecciones_ni_acepta_otros_esquemas(sim):
    d = Destino(tipo="http", url_env="X")
    with pytest.raises(ErrorEnvio, match="solo http"):
        HTTPGenerico("p", d, "file:///etc/passwd", sim.cliente(), {})
    with pytest.raises(ErrorEnvio, match="falta la URL"):
        HTTPGenerico("p", d, "", sim.cliente(), {})


def test_retry_after_en_segundos_y_fecha_http():
    ahora = datetime(2026, 11, 28, 15, 0, tzinfo=timezone.utc)
    assert retry_after("120") == 120
    assert retry_after("Sat, 28 Nov 2026 15:02:00 GMT", ahora) == 120
    assert retry_after("cualquier cosa") is None and retry_after(None) is None


# ------------------------------------------------------------------------------------------ Slack
def test_slack_manda_text_y_blocks(sim):
    _con(sim, "slack").enviar({"texto": "Venta", "blocks": [{"type": "section"}]}, "k")
    assert sim.slack == [{"text": "Venta", "blocks": [{"type": "section"}]}]


def test_slack_sin_texto_es_error_definitivo(sim):
    with pytest.raises(ErrorEnvio) as e:
        _con(sim, "slack").enviar({"otra": 1}, "k")
    assert not e.value.reintentable


def test_slack_429_con_retry_after(sim):
    sim.fallar("slack", status=429, encabezados={"Retry-After": "30"})
    with pytest.raises(ErrorEnvio) as e:
        _con(sim, "slack").enviar({"text": "x"}, "k")
    assert e.value.reintentable and e.value.espera == 30


def test_slack_url_secreta_no_aparece_en_el_error(sim):
    sim.fallar("slack", status="red")
    with pytest.raises(ErrorEnvio) as e:
        _con(sim, "slack").enviar({"text": "x"}, "k")
    assert "xyz" not in str(e.value)


# ------------------------------------------------------------------------------------------ Telegram
def test_telegram_texto_plano_y_recorte_a_4096(sim):
    r = _con(sim, "telegram").enviar({"texto": "a" * 5000}, "k")
    assert r.respuesta == "message_id=1"
    enviado = sim.telegram[0]
    assert enviado["chat_id"] == "99" and len(enviado["text"]) == 4096 and "parse_mode" not in enviado


def test_telegram_control_de_flujo_lee_retry_after_del_cuerpo(sim):
    sim.fallar("telegram", status=429)
    with pytest.raises(ErrorEnvio) as e:
        _con(sim, "telegram").enviar({"texto": "x"}, "k")
    assert e.value.reintentable and e.value.espera == 3


def test_telegram_token_nunca_en_errores(sim):
    for falla in ("red", 500):
        sim.fallar("telegram", status=falla)
        with pytest.raises(ErrorEnvio) as e:
            _con(sim, "telegram").enviar({"texto": "x"}, "k")
        assert "ABC-token" not in str(e.value)


def test_telegram_token_invalido_no_se_reintenta(sim):
    c = Telegram("t", Destino(tipo="telegram", chat_id="1"), "token-sin-formato", sim.cliente())
    with pytest.raises(ErrorEnvio) as e:
        c.enviar({"texto": "x"}, "k")
    assert e.value.status == 401 and not e.value.reintentable


# ------------------------------------------------------------------------------------------ Sheets
def test_sheets_encabezados_fila_y_sin_duplicar_en_reintento(sim):
    c = _con(sim, "sheets")
    c.enviar({"a": "uno", "b": 2}, "clave-1")
    r = c.enviar({"a": "uno", "b": 2}, "clave-1")  # reintento después de un corte
    c.enviar({"a": "dos", "b": 3}, "clave-2")
    filas = sim.hojas["planilla-de-prueba-123/'Hoja 1'"]
    assert filas == [["clave", "a", "b"], ["clave-1", "uno", 2], ["clave-2", "dos", 3]]
    assert "ya estaba" in r.respuesta


def test_sheets_modo_raw_y_formulas_neutralizadas(sim):
    _con(sim, "sheets", columnas=["a", "b", "c", "d"]).enviar(
        {"a": "=HYPERLINK(\"http://malo\")", "b": "+5491158973378", "c": "@SUMA(A1)", "d": "-2+3+cmd|' /C calc'!A0"},
        "k")
    assert "valueInputOption=RAW" in [x["url"] for x in sim.llamadas if x["metodo"] == "POST"][0]
    fila = sim.hojas["planilla-de-prueba-123/'Hoja 1'"][1]
    assert fila[1:] == ["'=HYPERLINK(\"http://malo\")", "+5491158973378", "'@SUMA(A1)", "'-2+3+cmd|' /C calc'!A0"]


def test_celda_tipos():
    assert celda(None) == "" and celda(True) == "sí" and celda(1.5) == 1.5 and celda({"a": 1}) == '{"a": 1}'
    assert celda("-15") == "-15"


def test_sheets_planilla_inexistente_y_token_roto(sim):
    sim.fallar("sheets", status=404)
    with pytest.raises(ErrorEnvio) as e:
        _con(sim, "sheets").enviar({}, "k")
    assert not e.value.reintentable

    def roto():
        raise RuntimeError("sin red")
    d = Destino(tipo="sheets", planilla_id_env="SHEETS_ID", columnas=["a"])
    c = crear_conector("s", d, _config(), sim.cliente(), sim.fabrica_smtp, roto)
    with pytest.raises(ErrorEnvio) as e:
        c.enviar({}, "k")
    assert e.value.reintentable


def test_sheets_hoja_con_apostrofo_y_espacios(sim):
    _con(sim, "sheets", hoja="Pedidos de José's").enviar({"a": 1}, "k")
    assert "planilla-de-prueba-123/'Pedidos de José''s'" in sim.hojas


# ------------------------------------------------------------------------------------------ HubSpot
def test_hubspot_upsert_por_email_sin_duplicar_y_sin_vaciar_campos(sim):
    c = _con(sim, "hubspot")
    c.enviar({"email": "Ana@Ejemplo.com", "firstname": "Ana", "phone": "+5491100000000"}, "k1")
    r = c.enviar({"email": "ana@ejemplo.com", "firstname": "", "company": "Clima Sur"}, "k2")
    assert len(sim.contactos) == 1
    props = sim.contactos["ana@ejemplo.com"]["properties"]
    assert props == {"email": "ana@ejemplo.com", "firstname": "Ana", "phone": "+5491100000000", "company": "Clima Sur"}
    assert r.respuesta == "contacto 1000"


def test_hubspot_sin_email_valido_no_se_reintenta(sim):
    with pytest.raises(ErrorEnvio) as e:
        _con(sim, "hubspot").enviar({"firstname": "Sin mail"}, "k")
    assert not e.value.reintentable


def test_hubspot_429_reintentable(sim):
    sim.fallar("hubspot", status=429, encabezados={"Retry-After": "10"})
    with pytest.raises(ErrorEnvio) as e:
        _con(sim, "hubspot").enviar({"email": "a@b.com"}, "k")
    assert e.value.reintentable and e.value.espera == 10


# ------------------------------------------------------------------------------------------ Email
def test_email_mensaje_completo(sim):
    _con(sim, "email").enviar({"asunto": "Consulta de José", "cuerpo": "Hola, quiero presupuesto."}, "clave-x")
    m = sim.correos[0]
    assert m["To"] == "ventas@ejemplo.com" and m["From"] == "avisos@ejemplo.com"
    assert m["Subject"] == "Consulta de José" and "presupuesto" in m.get_content()
    assert m["Message-ID"].startswith("<") and m["Message-ID"].endswith("@conector-webhooks>")


def test_email_sin_inyeccion_de_encabezados(sim):
    _con(sim, "email").enviar({"asunto": "Hola\r\nBcc: victima@otro.com", "cuerpo": "x",
                               "para": ["ventas@ejemplo.com\nBcc: x@y.com", "bien@ejemplo.com"]}, "k")
    m = sim.correos[0]
    assert m["Bcc"] is None and m["Subject"] == "Hola Bcc: victima@otro.com"
    assert m["To"] == "bien@ejemplo.com"


def test_email_errores_smtp(sim):
    with pytest.raises(ErrorEnvio) as e:
        _con(sim, "email", config=_config(SMTP_CLAVE="clave-mala")).enviar({"cuerpo": "x"}, "k")
    assert not e.value.reintentable
    sim.fallar("smtp", status=451)
    with pytest.raises(ErrorEnvio) as e:
        _con(sim, "email").enviar({"cuerpo": "x"}, "k")
    assert e.value.reintentable
    sim.fallar("smtp", status=550)
    with pytest.raises(ErrorEnvio) as e:
        _con(sim, "email").enviar({"cuerpo": "x"}, "k")
    assert not e.value.reintentable
    sim.fallar("smtp", status="red")
    with pytest.raises(ErrorEnvio) as e:
        _con(sim, "email").enviar({"cuerpo": "x"}, "k")
    assert e.value.reintentable


def test_email_sin_configurar_smtp(sim):
    with pytest.raises(ErrorEnvio, match="SMTP_HOST"):
        _con(sim, "email", config=_config(SMTP_HOST=""))


# ------------------------------------------------------------------------------------------ modo simulado
def test_modo_simulado_completa_lo_que_falta_del_env(sim):
    c = Config.desde_entorno({"SIMULAR_DESTINOS": "si"})
    for tipo, campos in [("http", {"url_env": "NO_EXISTE"}), ("slack", {"url_env": "NO_EXISTE"}),
                         ("telegram", {"chat_id": "1"}), ("sheets", {"planilla_id_env": "NO", "columnas": ["a"]}),
                         ("email", {"para": ["a@b.com"]}), ("hubspot", {})]:
        con = crear_conector(tipo, Destino(tipo=tipo, **campos), c, sim.cliente(), sim.fabrica_smtp)
        datos = {"texto": "x", "email": "a@b.com", "a": 1, "cuerpo": "x"}
        assert con.enviar(datos, "k").status in (200, 250)


def test_sin_modo_simulado_falta_configuracion_es_error_claro(sim):
    c = Config.desde_entorno({})
    with pytest.raises(ErrorEnvio, match="token del bot"):
        crear_conector("t", Destino(tipo="telegram", chat_id="1"), c, sim.cliente())
    with pytest.raises(ErrorEnvio, match="GOOGLE_CREDENCIALES"):
        crear_conector("s", Destino(tipo="sheets", planilla_id_env="X", columnas=["a"]), c, sim.cliente())
    with pytest.raises(ErrorEnvio, match="HubSpot"):
        crear_conector("h", Destino(tipo="hubspot"), c, sim.cliente())


def test_timeout_propio_de_cada_destino_llega_al_pedido():
    vistos = []

    def responder(p: httpx.Request):
        vistos.append(p.extensions["timeout"])
        return httpx.Response(200)

    d = Destino(tipo="http", url_env="X", timeout_segundos=3)
    HTTPGenerico("p", d, "https://x.com", httpx.Client(transport=httpx.MockTransport(responder)), {}).enviar({}, "k")
    assert vistos[0]["read"] == 3 and vistos[0]["connect"] == 3
