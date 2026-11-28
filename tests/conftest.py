"""Fixtures: base temporal, reloj falso, simulador de destinos y la app con el reglas.yaml de ejemplo."""

import json
import random
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))

from conector import reglas as R  # noqa: E402
from conector.almacen import Almacen  # noqa: E402
from conector.app import crear_app  # noqa: E402
from conector.config import Config  # noqa: E402
from conector.firmas import firmar  # noqa: E402
from conector.procesador import Servicios  # noqa: E402
from conector.simuladores import Simulador  # noqa: E402
from conector.tiempo import RelojFalso  # noqa: E402

ENTORNO = {
    "ADMIN_CLAVE": "clave-del-panel-123",
    "SIMULAR_DESTINOS": "no",
    "SECRETO_SHOPIFY": "secreto-shopify",
    "SECRETO_STRIPE": "whsec_secreto_stripe",
    "SECRETO_FORMULARIO": "secreto-formulario",
    "SLACK_WEBHOOK_VENTAS": "https://hooks.slack.com/services/T1/B1/xyz",
    "TELEGRAM_TOKEN": "123456:ABC-token",
    "SHEETS_ID": "planilla-de-prueba-123",
    "HUBSPOT_TOKEN": "pat-prueba",
    "ERP_URL": "https://erp.ejemplo.com/api/pedidos",
    "ERP_AUTORIZACION": "Bearer token-erp",
    "ERP_SECRETO_FIRMA": "firma-erp",
    "SMTP_HOST": "smtp.ejemplo.com",
    "SMTP_REMITENTE": "avisos@ejemplo.com",
    "SMTP_USUARIO": "avisos@ejemplo.com",
    "SMTP_CLAVE": "clave-smtp",
}


def armar(tmp_path, entorno=None, reglas=None) -> tuple[Servicios, Simulador, RelojFalso]:
    e = {**ENTORNO, "BASE_DATOS": str(tmp_path / "prueba.db"), **(entorno or {})}
    config = Config.desde_entorno(e)
    sim, reloj = Simulador(), RelojFalso()
    conf_reglas = R.desde_dict(reglas) if reglas is not None else R.cargar(RAIZ / "reglas.yaml")
    s = Servicios(config, conf_reglas, Almacen(config.base_datos), reloj, sim.cliente(),
                  fabrica_smtp=sim.fabrica_smtp, token_google=lambda: "token-google", azar=random.Random(7))
    return s, sim, reloj


@pytest.fixture
def entorno(tmp_path):
    return armar(tmp_path)


@pytest.fixture
def cliente(entorno):
    s, sim, reloj = entorno
    with TestClient(crear_app(s, worker=False)) as c:
        c.s, c.sim, c.reloj = s, sim, reloj
        yield c


def pedido_shopify(numero=1001, total="150000.00", estado="paid", **extra) -> dict:
    return {"id": 820982911946154500 + numero, "order_number": numero, "created_at": "2026-11-28T10:00:00-03:00",
            "total_price": total, "currency": "ARS", "financial_status": estado,
            "customer": {"first_name": "Ana", "last_name": "Pérez", "email": "Ana@Ejemplo.com"},
            "line_items": [{"title": "Aire acondicionado 3000 fg"}, {"title": "Instalación"}], **extra}


def enviar(cliente, origen, cuerpo, esquema=None, secreto=None, extra_enc=None, webhook_id="wh-1", momento=None,
           opciones=None, crudo=None):
    """Manda un webhook firmado como lo haría el proveedor."""
    crudo = crudo if crudo is not None else json.dumps(cuerpo, ensure_ascii=False).encode()
    momento = momento or int(cliente.reloj.ahora().timestamp())
    esquemas = {"tienda": ("shopify", "secreto-shopify"), "pagos": ("stripe", "whsec_secreto_stripe"),
                "formulario": ("hmac", "secreto-formulario")}
    esq, sec = esquemas.get(origen, (esquema, secreto))
    esq, sec = esquema or esq, secreto or sec
    if opciones is None and origen == "formulario":
        opciones = {"encabezado": "X-Firma", "encabezado_tiempo": "X-Firma-Tiempo"}
    h = {"Content-Type": "application/json", **firmar(esq, crudo, sec, momento, opciones)}
    if esq == "shopify":
        h["X-Shopify-Webhook-Id"] = webhook_id
    h.update(extra_enc or {})
    return cliente.post(f"/webhooks/{origen}", content=crudo, headers=h)


AUTH = {"Authorization": "Bearer clave-del-panel-123"}
