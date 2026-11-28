"""Simuladores de los servicios de destino (sin internet ni cuentas), con el formato de su documentación.

Se usan en las pruebas, en la demo y con SIMULAR_DESTINOS=si. Responden como el servicio real (códigos, cuerpo y
Retry-After) y permiten forzar fallas: `sim.fallar("slack", veces=2, status=503)`.

  - Slack (hooks.slack.com):       200 "ok"; 400 invalid_payload si falta 'text'.
  - Telegram (api.telegram.org):   {"ok": true, "result": {...}}; 401 si el token no es 'numero:texto'.
  - Google Sheets (sheets.googleapis.com): GET de rango A:A y POST ...:append guardando las filas en memoria.
  - HubSpot (api.hubapi.com):      batch/upsert por email (crea o actualiza, devuelve el id).
  - Cualquier otra URL:            HTTP genérico, 200 {"recibido": true}; guarda el Idempotency-Key y no
                                   duplica si llega dos veces la misma (como haría una API bien hecha).
  - SMTPFalso:                     reemplaza smtplib.SMTP y guarda los mensajes.
"""

from __future__ import annotations

import json
import re
import threading
from collections import defaultdict
from urllib.parse import unquote

import httpx


class Simulador:
    def __init__(self):
        self.llamadas: list[dict] = []
        self.slack: list[dict] = []
        self.telegram: list[dict] = []
        self.http: list[dict] = []
        self.hojas: dict[str, list[list]] = defaultdict(list)
        self.contactos: dict[str, dict] = {}
        self.correos: list = []
        self._fallas: dict[str, list[tuple[int | str, dict]]] = defaultdict(list)
        self._claves_http: set[str] = set()
        self._lock = threading.Lock()

    # --------------------------------------------------------------------------------- fallas forzadas
    def fallar(self, servicio: str, veces: int = 1, status: int | str = 503, encabezados: dict | None = None) -> None:
        """servicio: slack | telegram | sheets | hubspot | http | smtp. status 'timeout' simula que no responde."""
        self._fallas[servicio].extend([(status, encabezados or {})] * veces)

    def _falla(self, servicio: str):
        with self._lock:
            return self._fallas[servicio].pop(0) if self._fallas[servicio] else None

    # --------------------------------------------------------------------------------- HTTP
    def transporte(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._responder)

    def cliente(self) -> httpx.Client:
        return httpx.Client(transport=self.transporte(), timeout=10)

    def _responder(self, pedido: httpx.Request) -> httpx.Response:
        host = pedido.url.host
        servicio = {"hooks.slack.com": "slack", "api.telegram.org": "telegram",
                    "sheets.googleapis.com": "sheets", "api.hubapi.com": "hubspot"}.get(host, "http")
        with self._lock:
            self.llamadas.append({"servicio": servicio, "metodo": pedido.method, "url": str(pedido.url)})
        falla = self._falla(servicio)
        if falla:
            status, encabezados = falla
            if status == "timeout":
                raise httpx.ReadTimeout("simulado", request=pedido)
            if status == "red":
                raise httpx.ConnectError("simulado", request=pedido)
            if servicio == "telegram":
                cuerpo = {"ok": False, "error_code": status, "description": "Too Many Requests: retry after 3"
                          if status == 429 else "Simulado"}
                if status == 429:
                    cuerpo["parameters"] = {"retry_after": 3}
                return httpx.Response(int(status), json=cuerpo, headers=encabezados)
            return httpx.Response(int(status), text=f"error simulado {status}", headers=encabezados)
        return getattr(self, f"_{servicio}")(pedido)

    def _slack(self, p: httpx.Request) -> httpx.Response:
        datos = json.loads(p.content or b"{}")
        if not datos.get("text"):
            return httpx.Response(400, text="invalid_payload")
        with self._lock:
            self.slack.append(datos)
        return httpx.Response(200, text="ok")

    def _telegram(self, p: httpx.Request) -> httpx.Response:
        m = re.fullmatch(r"/bot(\d+:[\w-]+)/sendMessage", p.url.path)
        if not m:
            return httpx.Response(401, json={"ok": False, "error_code": 401, "description": "Unauthorized"})
        datos = json.loads(p.content or b"{}")
        if not datos.get("text"):
            return httpx.Response(400, json={"ok": False, "error_code": 400,
                                             "description": "Bad Request: message text is empty"})
        with self._lock:
            self.telegram.append(datos)
            n = len(self.telegram)
        return httpx.Response(200, json={"ok": True, "result": {"message_id": n, "chat": {"id": datos["chat_id"]},
                                                                "text": datos["text"]}})

    def _sheets(self, p: httpx.Request) -> httpx.Response:
        if not p.headers.get("authorization", "").startswith("Bearer "):
            return httpx.Response(401, json={"error": {"code": 401, "status": "UNAUTHENTICATED"}})
        m = re.fullmatch(r"/v4/spreadsheets/([^/]+)/values/(.+)", p.url.raw_path.decode().split("?")[0])
        if not m:
            return httpx.Response(404, json={"error": {"code": 404}})
        planilla, rango = m.group(1), unquote(m.group(2))
        hoja = rango.split("!")[0]
        clave = f"{planilla}/{hoja}"
        with self._lock:
            filas = self.hojas[clave]
            if p.method == "GET":
                return httpx.Response(200, json={"range": rango, "majorDimension": "ROWS",
                                                 "values": [[f[0]] for f in filas]})
            if p.method == "POST" and rango.endswith(":append"):
                if p.url.params.get("valueInputOption") not in ("RAW", "USER_ENTERED"):
                    return httpx.Response(400, json={"error": {"code": 400, "message": "valueInputOption"}})
                nuevas = json.loads(p.content)["values"]
                filas.extend(nuevas)
                return httpx.Response(200, json={"spreadsheetId": planilla,
                                                 "updates": {"updatedRows": len(nuevas)}})
        return httpx.Response(400, json={"error": {"code": 400}})

    def _hubspot(self, p: httpx.Request) -> httpx.Response:
        if p.headers.get("authorization", "") in ("", "Bearer "):
            return httpx.Response(401, json={"status": "error", "category": "INVALID_AUTHENTICATION"})
        if p.url.path != "/crm/v3/objects/contacts/batch/upsert":
            return httpx.Response(404, json={"status": "error"})
        resultados = []
        with self._lock:
            for entrada in json.loads(p.content)["inputs"]:
                email = entrada["id"].lower()
                contacto = self.contactos.setdefault(email, {"id": str(1000 + len(self.contactos)),
                                                             "properties": {}})
                contacto["properties"].update(entrada["properties"])
                resultados.append({"id": contacto["id"], "properties": contacto["properties"]})
        return httpx.Response(200, json={"status": "COMPLETE", "results": resultados})

    def _http(self, p: httpx.Request) -> httpx.Response:
        clave = p.headers.get("idempotency-key", "")
        with self._lock:
            if clave and clave in self._claves_http:
                return httpx.Response(200, json={"recibido": True, "repetido": True})
            self._claves_http.add(clave)
            self.http.append({"url": str(p.url), "metodo": p.method, "encabezados": dict(p.headers),
                              "cuerpo": json.loads(p.content or b"null")})
        return httpx.Response(200, json={"recibido": True})

    # --------------------------------------------------------------------------------- SMTP
    def fabrica_smtp(self, host: str, puerto: int, seguridad: str, timeout: float) -> "SMTPFalso":
        return SMTPFalso(self)


class SMTPFalso:
    def __init__(self, sim: Simulador):
        self.sim = sim

    def login(self, usuario: str, clave: str) -> None:
        if clave == "clave-mala":
            import smtplib  # noqa: PLC0415
            raise smtplib.SMTPAuthenticationError(535, b"5.7.8 Authentication failed")

    def send_message(self, mensaje) -> None:
        falla = self.sim._falla("smtp")
        if falla:
            import smtplib  # noqa: PLC0415
            status = falla[0]
            if status == "red":
                raise ConnectionRefusedError("simulado")
            raise smtplib.SMTPResponseException(int(status), b"simulado")
        with self.sim._lock:
            self.sim.correos.append(mensaje)

    def quit(self) -> None:
        pass
