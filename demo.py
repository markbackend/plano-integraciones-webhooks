"""Demo de punta a punta en segundos, sin internet ni cuentas.

Usa la aplicación de verdad (FastAPI, reglas.yaml del repo, SQLite en una carpeta temporal) con webhooks firmados
como los mandan Shopify, Stripe y un formulario propio. Los destinos (Slack, Telegram, Google Sheets, HubSpot,
email y la API del ERP) son simuladores con el formato de su documentación, y el reloj se adelanta para ver los
reintentos sin esperar.

    .venv/Scripts/python.exe demo.py        (Linux/Mac: .venv/bin/python demo.py)
"""

import base64
import json
import logging
import random
import sys
import tempfile
import warnings
from pathlib import Path

warnings.filterwarnings("ignore", message="Using `httpx` with `starlette.testclient`")
from fastapi.testclient import TestClient  # noqa: E402

from conector import reglas as R
from conector.almacen import Almacen
from conector.app import crear_app
from conector.config import Config
from conector.firmas import firmar
from conector.procesador import Servicios, procesar
from conector.simuladores import Simulador
from conector.tiempo import RelojFalso

RAIZ = Path(__file__).resolve().parent
CLAVE = "clave-de-la-demo-123"
ENTORNO = {
    "ADMIN_CLAVE": CLAVE, "SIMULAR_DESTINOS": "si", "MAX_INTENTOS": "4",
    "SECRETO_SHOPIFY": "secreto-shopify-demo", "SECRETO_STRIPE": "whsec_demo", "SECRETO_FORMULARIO": "secreto-form",
    "ERP_URL": "https://erp.cliente-demo.com/api/pedidos", "ERP_SECRETO_FIRMA": "firma-erp",
}
API = {"Authorization": f"Bearer {CLAVE}"}


def paso(texto: str) -> None:
    print(f"\n== {texto}")


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # consola de Windows con acentos
    logging.basicConfig(level=logging.WARNING, stream=sys.stdout, format="   [log] %(message)s")
    carpeta = Path(tempfile.mkdtemp(prefix="demo-conector-"))
    config = Config.desde_entorno({**ENTORNO, "BASE_DATOS": str(carpeta / "demo.db")})
    sim, reloj = Simulador(), RelojFalso()
    s = Servicios(config, R.cargar(RAIZ / "reglas.yaml"), Almacen(config.base_datos), reloj, sim.cliente(),
                  fabrica_smtp=sim.fabrica_smtp, azar=random.Random(1))

    def webhook(c, origen, cuerpo, esquema, secreto, extra=None, opciones=None):
        crudo = json.dumps(cuerpo, ensure_ascii=False).encode()
        h = {"Content-Type": "application/json",
             **firmar(esquema, crudo, secreto, int(reloj.ahora().timestamp()), opciones), **(extra or {})}
        return c.post(f"/webhooks/{origen}", content=crudo, headers=h)

    def cola(titulo: str) -> None:
        r = procesar(s)
        print(f"   cola ({titulo}): {r['ok']} enviadas, {r['reintento']} para reintentar, {r['fallida']} fallidas")

    pedido = {"id": 5551001, "order_number": 1001, "created_at": "2026-11-28T10:15:00-03:00",
              "total_price": "245000.00", "currency": "ARS", "financial_status": "paid",
              "customer": {"first_name": "Ana", "last_name": "Pérez", "email": "Ana.Perez@Ejemplo.com"},
              "line_items": [{"title": "Aire acondicionado 4500 fg"}, {"title": "Instalación"}]}

    with TestClient(crear_app(s, worker=False)) as c:
        paso("1. Shopify avisa un pedido pagado de $ 245.000 (firma X-Shopify-Hmac-SHA256)")
        r = webhook(c, "tienda", pedido, "shopify", ENTORNO["SECRETO_SHOPIFY"], {"X-Shopify-Webhook-Id": "wh-1001"})
        print(f"   respuesta {r.status_code} {r.json()}  (rápida: todavía no se llamó a ningún destino)")
        print("   Fallas forzadas: la API del ERP está caída (503 dos veces) y Slack pide esperar (429, 20 s)")
        sim.fallar("http", veces=2, status=503)
        sim.fallar("slack", veces=1, status=429, encabezados={"Retry-After": "20"})
        cola("primera pasada")
        for minutos in (1, 2, 4):
            reloj.adelantar(minutos * 60)
            cola(f"+{minutos} min")
        print(f"   Planilla 'Pedidos': {sim.hojas[next(iter(sim.hojas))][1][:6]}")
        print(f"   Slack: {sim.slack[0]['text']}")
        print(f"   Telegram al dueño: {sim.telegram[0]['text']}")
        erp = sim.http[0]
        print(f"   ERP recibió el pedido {erp['cuerpo']['pedido']} con Idempotency-Key "
              f"{erp['encabezados']['idempotency-key'][:12]}... y firma {erp['encabezados']['x-firma'][:20]}...")

        paso("2. Shopify reintenta el mismo aviso (pasa si tardamos en responder)")
        r = webhook(c, "tienda", pedido, "shopify", ENTORNO["SECRETO_SHOPIFY"], {"X-Shopify-Webhook-Id": "wh-1001"})
        print(f"   respuesta {r.status_code}, duplicado={r.json()['duplicado']}: no se manda nada de nuevo")
        cola("después del duplicado")

        paso("3. Alguien manda un pedido falso sin conocer el secreto")
        r = webhook(c, "tienda", {**pedido, "total_price": "1"}, "shopify", "adivinando",
                    {"X-Shopify-Webhook-Id": "falso"})
        print(f"   respuesta {r.status_code} {r.json()}: no se guarda ni se procesa")

        paso("4. Stripe avisa un pago rechazado (Stripe-Signature t=...,v1=...)")
        evento = {"id": "evt_3Q", "type": "payment_intent.payment_failed",
                  "data": {"object": {"last_payment_error": {"message": "Fondos insuficientes"}}}}
        webhook(c, "pagos", evento, "stripe", ENTORNO["SECRETO_STRIPE"])
        cola("pago rechazado")
        print(f"   Slack: {sim.slack[-1]['text']}")

        paso("5. Llega una consulta del formulario del sitio (HMAC con hora contra reenvíos)")
        form = {"id": "form-77", "nombre": "Luis Gómez", "email": "luis@ejemplo.com", "telefono": "+5491155550000",
                "mensaje": "Hola, necesito presupuesto urgente para 3 equipos"}
        webhook(c, "formulario", form, "hmac", ENTORNO["SECRETO_FORMULARIO"],
                opciones={"encabezado": "X-Firma", "encabezado_tiempo": "X-Firma-Tiempo"})
        print("   Fallas forzadas: el chat de Telegram no existe (400) en el próximo pedido grande")
        sim.fallar("telegram", veces=1, status=400)
        pedido2 = {**pedido, "id": 5551002, "order_number": 1002, "total_price": "180000.00"}
        webhook(c, "tienda", pedido2, "shopify", ENTORNO["SECRETO_SHOPIFY"], {"X-Shopify-Webhook-Id": "wh-1002"})
        cola("formulario y segundo pedido")
        contacto = sim.contactos["luis@ejemplo.com"]
        print(f"   HubSpot: contacto {contacto['id']} {contacto['properties']['firstname']} "
              f"({contacto['properties']['email']})")
        print(f"   Email a ventas: '{sim.correos[0]['Subject']}'")

        paso("6. Panel: la entrega a Telegram quedó en fallidas (error definitivo, no se reintenta sola)")
        fallidas = c.get("/api/entregas", params={"estado": "fallida"}, headers=API).json()["entregas"]
        for f in fallidas:
            print(f"   entrega {f['id']} -> {f['destino']}: {f['ultimo_error'][:70]}")
        print("   Se corrige el chat_id y se toca 'Reenviar' (acá por la API)")
        for f in fallidas:
            c.post(f"/api/entregas/{f['id']}/reenviar", headers=API)
        cola("reenvío")
        print(f"   Telegram: {sim.telegram[-1]['text']}")

        paso("7. Resumen del panel (/admin)")
        resumen = c.get("/api/resumen", headers=API).json()
        print(f"   eventos: {resumen['eventos']}, entregas: {resumen['entregas']}")
        for d in resumen["por_destino"]:
            print(f"   {d['destino']:<17} enviadas {d['ok']}  en cola {d['pendientes']}  fallidas {d['fallidas']}")
        basic = "Basic " + base64.b64encode(f"admin:{CLAVE}".encode()).decode()
        panel = c.get("/admin", headers={"Authorization": basic})
        print(f"   GET /admin -> {panel.status_code} ({len(panel.text)} bytes de HTML)")

    ok = (resumen["entregas"]["ok"] == 11 and resumen["entregas"]["fallida"] == 0 and len(sim.http) == 2
          and len(sim.slack) == 3 and len(sim.telegram) == 2 and len(sim.correos) == 1)
    print("\nDEMO OK" if ok else "\nDEMO CON PROBLEMAS (revisar la salida)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
