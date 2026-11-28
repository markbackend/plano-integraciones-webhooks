"""API HTTP de punta a punta: webhooks reales con firma, panel con clave y CSRF, API JSON y seguridad."""

import base64
import json
import re

import pytest
from fastapi.testclient import TestClient

from conector.app import crear_app
from conector.procesador import procesar
from tests.conftest import AUTH, armar, enviar, pedido_shopify

BASIC = {"Authorization": "Basic " + base64.b64encode(b"admin:clave-del-panel-123").decode()}


def _csrf(html: str) -> str:
    return re.search(r"name='csrf' value='([0-9a-f]+)'", html).group(1)


# ------------------------------------------------------------------------------------------ webhooks
def test_flujo_completo_shopify_a_slack_telegram_planilla_y_erp(cliente):
    r = enviar(cliente, "tienda", pedido_shopify())
    assert r.status_code == 200 and r.json()["entregas"] == 4 and r.json()["duplicado"] is False
    assert procesar(cliente.s)["ok"] == 4
    assert cliente.sim.slack[0]["text"] == "Venta grande: pedido 1001 de Ana por ARS 150000.00"
    assert cliente.sim.http[0]["cuerpo"]["total"] == 150000


def test_stripe_y_formulario_propio(cliente):
    evento = {"id": "evt_1", "type": "payment_intent.payment_failed",
              "data": {"object": {"last_payment_error": {"message": "Fondos insuficientes"}}}}
    assert enviar(cliente, "pagos", evento).json()["entregas"] == 1
    form = {"id": "f-1", "nombre": "Luis", "email": "luis@ejemplo.com", "mensaje": "Necesito presupuesto urgente"}
    assert enviar(cliente, "formulario", form).json()["entregas"] == 2  # CRM + mail
    procesar(cliente.s)
    assert "Fondos insuficientes" in cliente.sim.slack[0]["text"]
    assert cliente.sim.contactos["luis@ejemplo.com"]["properties"]["firstname"] == "Luis"
    assert cliente.sim.correos[0]["Subject"] == "Consulta de Luis desde el sitio"


def test_firma_invalida_401_sin_detalles(cliente):
    r = enviar(cliente, "tienda", pedido_shopify(), secreto="otro")
    assert r.status_code == 401 and r.json() == {"detail": "Firma inválida"}
    assert cliente.s.almacen.resumen()["eventos"] == 0


def test_reenvio_de_un_pedido_capturado_hace_rato_se_rechaza(cliente):
    momento = int(cliente.reloj.ahora().timestamp()) - 600
    r = enviar(cliente, "formulario", {"id": "f", "email": "a@b.com"}, momento=momento)
    assert r.status_code == 401


def test_origen_desconocido_404_y_sin_secreto_503(tmp_path):
    s, sim, reloj = armar(tmp_path, {"SECRETO_STRIPE": ""})
    with TestClient(crear_app(s, worker=False)) as c:
        c.s, c.sim, c.reloj = s, sim, reloj
        assert c.post("/webhooks/nada", content=b"{}").status_code == 404
        assert enviar(c, "pagos", {"id": "evt"}).status_code == 503


def test_duplicado_responde_200_para_que_el_proveedor_no_reintente(cliente):
    enviar(cliente, "tienda", pedido_shopify(), webhook_id="igual")
    r = enviar(cliente, "tienda", pedido_shopify(), webhook_id="igual")
    assert r.status_code == 200 and r.json()["duplicado"] is True


def test_cuerpo_grande_413_json_roto_400_tipo_raro_415(cliente):
    assert enviar(cliente, "tienda", None, crudo=b"x" * (513 * 1024)).status_code == 413
    assert enviar(cliente, "tienda", None, crudo=b"{roto").status_code == 400
    assert enviar(cliente, "tienda", None, crudo=b'"texto"').status_code == 400
    r = enviar(cliente, "tienda", None, crudo=b"<xml/>", extra_enc={"Content-Type": "application/xml"})
    assert r.status_code == 415


def test_formulario_urlencoded_como_el_ping_de_woocommerce(cliente):
    r = enviar(cliente, "tienda", None, crudo=b"webhook_id=12",
               extra_enc={"Content-Type": "application/x-www-form-urlencoded"})
    assert r.status_code == 200 and r.json()["entregas"] == 0
    ev = cliente.s.almacen.evento(r.json()["evento"])
    assert ev["cuerpo"] == {"webhook_id": "12"}


def test_no_se_guardan_firmas_ni_tokens_en_los_encabezados(cliente):
    r = enviar(cliente, "tienda", pedido_shopify(), extra_enc={"Authorization": "Bearer x", "X-Api-Key": "k"})
    guardados = cliente.s.almacen.evento(r.json()["evento"])["encabezados"]
    assert "x-shopify-hmac-sha256" not in guardados and "authorization" not in guardados
    assert "x-api-key" not in guardados and guardados["x-shopify-webhook-id"] == "wh-1"


def test_slack_url_verification(tmp_path):
    reglas = {"origenes": {"slack": {"firma": "slack", "secreto_env": "SECRETO_SLACK"}},
              "destinos": {"d": {"tipo": "http", "url_env": "ERP_URL"}},
              "reglas": [{"nombre": "r", "origen": "slack", "destinos": ["d"]}]}
    s, sim, reloj = armar(tmp_path, {"SECRETO_SLACK": "firma-slack"}, reglas=reglas)
    with TestClient(crear_app(s, worker=False)) as c:
        c.s, c.sim, c.reloj = s, sim, reloj
        r = enviar(c, "slack", {"type": "url_verification", "challenge": "abc123", "token": "x"},
                   esquema="slack", secreto="firma-slack")
        assert r.status_code == 200 and r.text == "abc123"
        assert enviar(c, "slack", {"type": "url_verification", "challenge": "abc"}, esquema="slack",
                      secreto="mala").status_code == 401


def test_verificacion_de_meta_con_hub_challenge(tmp_path):
    reglas = {"origenes": {"whatsapp": {"firma": "github", "secreto_env": "APP_SECRET", "verify_token_env": "VT"}},
              "destinos": {"d": {"tipo": "http", "url_env": "ERP_URL"}},
              "reglas": [{"nombre": "r", "origen": "whatsapp", "destinos": ["d"]}]}
    s, sim, reloj = armar(tmp_path, {"APP_SECRET": "a", "VT": "mi-token"}, reglas=reglas)
    with TestClient(crear_app(s, worker=False)) as c:
        ok = c.get("/webhooks/whatsapp", params={"hub.mode": "subscribe", "hub.verify_token": "mi-token",
                                                 "hub.challenge": "777"})
        assert ok.status_code == 200 and ok.text == "777"
        mal = c.get("/webhooks/whatsapp", params={"hub.mode": "subscribe", "hub.verify_token": "otro",
                                                  "hub.challenge": "777"})
        assert mal.status_code == 403
        assert c.get("/webhooks/tienda", params={"hub.mode": "subscribe"}).status_code == 403


def test_salud(cliente):
    r = cliente.get("/salud")
    assert r.status_code == 200 and r.json()["ok"] is True and r.headers["x-content-type-options"] == "nosniff"


# ------------------------------------------------------------------------------------------ panel y API
def test_panel_y_api_piden_clave(cliente):
    assert cliente.get("/admin").status_code == 401
    assert cliente.get("/admin").headers["www-authenticate"].startswith("Basic")
    assert cliente.get("/api/resumen").status_code == 401
    assert cliente.get("/api/resumen", headers={"Authorization": "Bearer otra-clave-123"}).status_code == 401
    assert cliente.get("/api/resumen", headers=BASIC).status_code == 401  # la API solo acepta Bearer
    assert cliente.get("/api/resumen", headers=AUTH).status_code == 200
    assert cliente.get("/admin", headers=BASIC).status_code == 200


def test_sin_admin_clave_el_panel_queda_cerrado(tmp_path):
    s, _, _ = armar(tmp_path, {"ADMIN_CLAVE": ""})
    with TestClient(crear_app(s, worker=False)) as c:
        assert c.get("/admin", headers=BASIC).status_code == 503
        assert c.get("/api/resumen", headers={"Authorization": "Bearer "}).status_code == 503


def test_fuerza_bruta_bloqueada(cliente):
    malo = {"Authorization": "Bearer intento-equivocado"}
    for _ in range(10):
        assert cliente.get("/api/resumen", headers=malo).status_code == 401
    r = cliente.get("/api/resumen", headers=AUTH)
    assert r.status_code == 429 and r.headers["retry-after"] == "900"


def test_panel_muestra_eventos_y_escapa_html(cliente):
    p = pedido_shopify()
    p["customer"]["first_name"] = "<script>alert(1)</script>"
    r = enviar(cliente, "tienda", p)
    procesar(cliente.s)
    lista = cliente.get("/admin", headers=BASIC)
    assert "wh-1" in lista.text and "4 ok" in lista.text
    assert lista.headers["content-security-policy"].startswith("default-src 'none'")
    detalle = cliente.get(f"/admin/eventos/{r.json()['evento']}", headers=BASIC)
    assert "<script>alert(1)</script>" not in detalle.text and "&lt;script&gt;" in detalle.text
    assert cliente.get("/admin/eventos/999", headers=BASIC).status_code == 404


def test_boton_reenviar_con_csrf(cliente):
    cliente.sim.fallar("slack", status=404)
    enviar(cliente, "tienda", pedido_shopify())
    procesar(cliente.s)
    pagina = cliente.get("/admin/fallidas", headers=BASIC)
    assert "slack_ventas" in pagina.text and "404" in pagina.text
    entrega = cliente.s.almacen.listar_entregas("fallida")[0]["id"]
    sin_token = cliente.post(f"/admin/entregas/{entrega}/reenviar", headers=BASIC, data={"csrf": "x"})
    assert sin_token.status_code == 403
    r = cliente.post(f"/admin/entregas/{entrega}/reenviar", headers=BASIC,
                     data={"csrf": _csrf(pagina.text), "volver": "https://malo.com"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/admin?aviso=")
    assert procesar(cliente.s)["ok"] == 1 and len(cliente.sim.slack) == 1


def test_reenviar_todas_desde_el_panel(cliente):
    cliente.sim.fallar("telegram", veces=2, status=400)
    enviar(cliente, "tienda", pedido_shopify(1), webhook_id="a")
    enviar(cliente, "tienda", pedido_shopify(2), webhook_id="b")
    procesar(cliente.s)
    pagina = cliente.get("/admin/fallidas", headers=BASIC)
    r = cliente.post("/admin/fallidas/reenviar", headers=BASIC, data={"csrf": _csrf(pagina.text)},
                     follow_redirects=False)
    assert r.status_code == 303 and "2%20entrega" in r.headers["location"]
    procesar(cliente.s)
    assert cliente.s.almacen.resumen()["entregas"]["fallida"] == 0


def test_api_eventos_paginados_filtros_y_reenviar(cliente):
    for n in range(5):
        enviar(cliente, "tienda", pedido_shopify(n, total="10"), webhook_id=f"w{n}")
    cliente.sim.fallar("http", veces=5, status=400)
    procesar(cliente.s)
    pagina1 = cliente.get("/api/eventos", params={"limite": 2}, headers=AUTH).json()
    assert [e["id_externo"] for e in pagina1["eventos"]] == ["w4", "w3"] and pagina1["siguiente"]
    pagina2 = cliente.get("/api/eventos", params={"limite": 2, "antes_de": pagina1["siguiente"]}, headers=AUTH).json()
    assert [e["id_externo"] for e in pagina2["eventos"]] == ["w2", "w1"]
    assert len(cliente.get("/api/eventos", params={"estado": "fallida"}, headers=AUTH).json()["eventos"]) == 5
    assert cliente.get("/api/eventos", params={"estado": "x"}, headers=AUTH).status_code == 422
    assert cliente.get("/api/eventos", params={"limite": 1000}, headers=AUTH).status_code == 422
    fallidas = cliente.get("/api/entregas", params={"estado": "fallida"}, headers=AUTH).json()["entregas"]
    assert len(fallidas) == 5
    assert cliente.post(f"/api/entregas/{fallidas[0]['id']}/reenviar", headers=AUTH).json()["ok"]
    assert cliente.post(f"/api/entregas/{fallidas[0]['id']}/reenviar", headers=AUTH).status_code == 409
    assert cliente.post("/api/entregas/9999/reenviar", headers=AUTH).status_code == 404
    assert cliente.post("/api/fallidas/reenviar", params={"destino": "erp"}, headers=AUTH).json()["reenviadas"] == 4
    assert cliente.post("/api/procesar", headers=AUTH).json()["ok"] == 5
    detalle = cliente.get(f"/api/eventos/{pagina1['eventos'][0]['id']}", headers=AUTH).json()
    assert detalle["cuerpo"]["order_number"] == 4 and detalle["entregas"][0]["intentos_detalle"]


def test_error_interno_no_muestra_detalles(cliente, monkeypatch):
    def explotar(*a, **k):
        raise RuntimeError("ruta secreta C:/datos")
    monkeypatch.setattr(cliente.s.almacen, "resumen", explotar)
    r = cliente.get("/salud")
    assert r.status_code == 500 and "secreta" not in r.text and r.json()["pedido"]


def test_openapi_documenta_webhooks_y_api_sin_el_panel(cliente):
    rutas = cliente.get("/openapi.json").json()["paths"]
    assert "/webhooks/{origen}" in rutas and "/api/eventos" in rutas and "/admin" not in rutas


def test_bucle_del_worker_procesa_solo(tmp_path):
    import time
    s, sim, reloj = armar(tmp_path, {"WORKER_CADA_SEG": "1"})
    with TestClient(crear_app(s, worker=True)) as c:
        c.s, c.sim, c.reloj = s, sim, reloj
        enviar(c, "tienda", pedido_shopify())
        for _ in range(50):
            if len(sim.slack) == 1:
                break
            time.sleep(0.1)
    assert len(sim.slack) == 1


@pytest.mark.parametrize("clave", ["corta"])
def test_admin_clave_corta_no_arranca(tmp_path, clave):
    from conector.config import ErrorConfig
    with pytest.raises(ErrorConfig):
        armar(tmp_path, {"ADMIN_CLAVE": clave})


def test_logs_no_muestran_token_de_telegram_ni_url_de_slack(cliente, caplog):
    """Encontrado al levantar el servidor real: httpx logueaba en INFO la URL con /bot<token>/."""
    import logging
    caplog.set_level(logging.INFO)
    logging.getLogger("httpx").setLevel(logging.WARNING)  # lo que hace crear_app (caplog lo baja a INFO)
    cliente.sim.fallar("telegram", status=500)
    enviar(cliente, "tienda", pedido_shopify())
    procesar(cliente.s)
    texto = caplog.text
    assert "ABC-token" not in texto and "B1/xyz" not in texto
    assert "telegram_duenio" in texto  # el error sí se loguea, sin el token


def test_crear_app_sube_el_nivel_de_log_de_httpx(cliente):
    import logging
    assert logging.getLogger("httpx").level == logging.WARNING


def test_payload_json_de_lista(cliente):
    r = enviar(cliente, "formulario", None, crudo=json.dumps([{"id": 1}]).encode())
    assert r.status_code == 200 and r.json()["entregas"] == 0
