"""API HTTP (FastAPI): webhooks de entrada, panel web con clave y API JSON.

  POST /webhooks/{origen}        recibe un webhook (firma verificada) y lo encola
  GET  /webhooks/{origen}        verificación de Meta (hub.challenge), si el origen tiene verify_token_env
  GET  /salud                    para el monitoreo del hosting
  GET  /admin                    panel: resumen, eventos (filtros), detalle con intentos, fallidas y "Reenviar"
  /api/...                       lo mismo en JSON con Authorization: Bearer <ADMIN_CLAVE>

El trabajo de mandar a los destinos lo hace un bucle en segundo plano (WORKER_EN_SERVIDOR=si) o un cron externo
que llame a POST /api/procesar.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import html
import json
import logging
import secrets
import time
import uuid
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import Depends, FastAPI, Form, Header, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse

from . import __version__
from . import reglas as R
from .almacen import ESTADOS_ENTREGA, Almacen
from .config import Config
from .firmas import problema_secreto
from .procesador import Servicios, procesar, recibir
from .tiempo import Reloj, local
from .estilo import ESTILO_BASE

log = logging.getLogger("conector.app")


class Limitador:
    """Intentos fallidos de clave por IP (ventana deslizante en memoria; con varios procesos, en el proxy)."""

    def __init__(self, maximo: int = 10, ventana: float = 900):
        self.maximo, self.ventana = maximo, ventana
        self.marcas: dict[str, deque] = defaultdict(deque)

    def bloqueado(self, ip: str) -> bool:
        if ip not in self.marcas:
            return False
        cola, ahora = self.marcas[ip], time.monotonic()
        while cola and ahora - cola[0] > self.ventana:
            cola.popleft()
        if not cola:
            del self.marcas[ip]  # sin esto el diccionario crece con cada IP que alguna vez se equivocó
            return False
        return len(cola) >= self.maximo

    def fallo(self, ip: str) -> None:
        self.marcas[ip].append(time.monotonic())


def armar_servicios(config: Config | None = None) -> Servicios:
    config = config or Config.desde_entorno()
    reglas = R.cargar(config.reglas)
    faltan = reglas.variables_faltantes(config.entorno)
    if faltan:
        log.warning("Variables de reglas.yaml sin valor en el .env: %s", ", ".join(faltan))
    for nombre, o in reglas.origenes.items():
        secreto = config.valor(o.secreto_env)
        problema = problema_secreto(o.firma, secreto, o.secreto_env, o.opciones_firma()) if secreto else ""
        if problema:
            log.error("Origen '%s': %s", nombre, problema)
    http = httpx.Client(timeout=httpx.Timeout(15, connect=5), follow_redirects=False)
    fabrica = None
    if config.simular_destinos:
        from .simuladores import Simulador  # noqa: PLC0415

        sim = Simulador()
        http = sim.cliente()
        fabrica = sim.fabrica_smtp
        log.warning("SIMULAR_DESTINOS=si: no se manda nada de verdad (Slack, Telegram, Sheets, HubSpot, email y "
                    "HTTP van a un simulador en memoria)")
    s = Servicios(config, reglas, Almacen(config.base_datos), Reloj(), http)
    if fabrica:
        s.fabrica_smtp = fabrica
    return s


def crear_app(servicios: Servicios | None = None, worker: bool | None = None) -> FastAPI:
    s = servicios or armar_servicios()
    silenciar_logs_con_secretos()
    c = s.config
    worker = c.worker_en_servidor if worker is None else worker
    csrf = hmac.new((c.admin_clave or secrets.token_hex(16)).encode(), b"csrf-panel-conector",
                    hashlib.sha256).hexdigest()[:32]
    limitador = Limitador()
    despertar = asyncio.Event()
    bucle_eventos: list[asyncio.AbstractEventLoop] = []
    max_cuerpo = c.max_cuerpo_kb * 1024

    def avisar_worker() -> None:
        """Despierta al worker. Se llama desde endpoints sync (threadpool): asyncio.Event no es thread-safe, por eso
        se agenda en el bucle de eventos con call_soon_threadsafe."""
        if bucle_eventos:
            bucle_eventos[0].call_soon_threadsafe(despertar.set)

    @asynccontextmanager
    async def ciclo_de_vida(_app: FastAPI):
        bucle_eventos.append(asyncio.get_running_loop())
        tarea = asyncio.create_task(_bucle(s, despertar)) if worker else None
        yield
        if tarea:
            tarea.cancel()
        s.http.close()

    app = FastAPI(title="Conector entre herramientas", version=__version__, lifespan=ciclo_de_vida,
                  description="Recibe webhooks firmados, los guarda en una cola persistente y los reparte a Slack, "
                              "Telegram, Google Sheets, email, HubSpot o cualquier API, con reintentos y reenvío.")
    app.state.servicios = s

    @app.middleware("http")
    async def seguridad(request: Request, siguiente):
        id_pedido = uuid.uuid4().hex[:12]
        try:
            respuesta = await siguiente(request)
        except Exception:  # noqa: BLE001 - nunca mostrar detalles internos
            log.exception("Error no controlado en %s %s (pedido %s)", request.method, request.url.path, id_pedido)
            respuesta = JSONResponse({"detail": "Error interno", "pedido": id_pedido}, status_code=500)
        respuesta.headers.setdefault("X-Content-Type-Options", "nosniff")
        respuesta.headers.setdefault("X-Pedido", id_pedido)
        if request.url.path.startswith(("/admin", "/api")):
            respuesta.headers.setdefault("Cache-Control", "no-store")
            respuesta.headers.setdefault("X-Frame-Options", "DENY")
            respuesta.headers.setdefault("Content-Security-Policy",
                                         "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
        return respuesta

    @app.exception_handler(RequestValidationError)
    async def _validacion(_: Request, e: RequestValidationError):
        errores = [{"campo": ".".join(str(x) for x in err.get("loc", [])[1:]), "error": err.get("msg", "")}
                   for err in e.errors()]
        return JSONResponse({"detail": "Datos inválidos", "errores": errores}, status_code=422)

    # ------------------------------------------------------------------------------ públicos
    @app.get("/salud", tags=["sistema"])
    def salud():
        r = s.almacen.resumen()
        return {"ok": True, "version": __version__, "pendientes": r["entregas"]["pendiente"],
                "fallidas": r["entregas"]["fallida"]}

    @app.post("/webhooks/{origen}", tags=["webhooks"], summary="Recibir un webhook")
    async def webhook(origen: str, request: Request):
        largo = request.headers.get("content-length", "0")
        if not largo.isdigit():
            raise HTTPException(400, "Content-Length inválido")
        if int(largo) > max_cuerpo:
            raise HTTPException(413, "Cuerpo demasiado grande")
        crudo = b""
        async for trozo in request.stream():  # sin Content-Length (chunked) también se corta en el máximo
            crudo += trozo
            if len(crudo) > max_cuerpo:
                raise HTTPException(413, "Cuerpo demasiado grande")
        r = await asyncio.to_thread(recibir, s, origen, crudo, dict(request.headers), dict(request.query_params))
        if r.status == 200 and isinstance(r.cuerpo, dict) and r.cuerpo.get("entregas"):
            avisar_worker()
        if r.texto_plano:
            return PlainTextResponse(str(r.cuerpo))
        return JSONResponse(r.cuerpo, status_code=r.status)

    @app.get("/webhooks/{origen}", tags=["webhooks"], summary="Verificación de suscripción (Meta)")
    def verificar_meta(origen: str, modo: str = Query("", alias="hub.mode"),
                       token: str = Query("", alias="hub.verify_token"),
                       desafio: str = Query("", alias="hub.challenge", max_length=200)):
        o = s.reglas.origenes.get(origen)
        esperado = c.valor(o.verify_token_env) if o else ""
        if o and esperado and modo == "subscribe" and \
                secrets.compare_digest(token.encode("utf-8", "replace"), esperado.encode()):
            return PlainTextResponse(desafio)
        raise HTTPException(403, "Verificación rechazada")

    # ------------------------------------------------------------------------------ autenticación
    def _clave(request: Request, authorization: str | None, basic: bool) -> None:
        if not c.admin_clave:
            raise HTTPException(503, "Configurar ADMIN_CLAVE en el .env para usar el panel")
        ip = request.client.host if request.client else "?"
        if limitador.bloqueado(ip):
            raise HTTPException(429, "Demasiados intentos. Probá en 15 minutos.", headers={"Retry-After": "900"})
        recibida = ""
        if authorization and authorization.startswith("Bearer "):
            recibida = authorization.removeprefix("Bearer ").strip()
        elif basic and authorization and authorization.startswith("Basic "):
            try:
                recibida = base64.b64decode(authorization[6:], validate=True).decode().split(":", 1)[1]
            except (ValueError, IndexError):
                recibida = ""
        if not recibida or not secrets.compare_digest(recibida.encode("utf-8", "replace"), c.admin_clave.encode()):
            if recibida:
                limitador.fallo(ip)
            cab = {"WWW-Authenticate": 'Basic realm="conector", charset="UTF-8"'} if basic else {}
            raise HTTPException(401, "No autorizado", headers=cab)

    def panel(request: Request, authorization: str | None = Header(None)) -> None:
        _clave(request, authorization, basic=True)

    def api(request: Request, authorization: str | None = Header(None)) -> None:
        _clave(request, authorization, basic=False)

    def _entrega_o_404(entrega_id: int) -> dict:
        e = s.almacen.entrega(entrega_id)
        if not e:
            raise HTTPException(404, "No existe esa entrega")
        return e

    # ------------------------------------------------------------------------------ API JSON
    @app.get("/api/resumen", tags=["api"], dependencies=[Depends(api)])
    def api_resumen():
        return s.almacen.resumen()

    @app.get("/api/eventos", tags=["api"], dependencies=[Depends(api)])
    def api_eventos(origen: str | None = Query(None, max_length=40),
                    estado: str | None = Query(None, pattern="^(ok|pendiente|fallida|sin_reglas)$"),
                    limite: int = Query(50, ge=1, le=200), antes_de: int | None = Query(None, ge=1)):
        filas = s.almacen.listar_eventos(origen, estado, limite, antes_de)
        return {"eventos": filas, "siguiente": filas[-1]["id"] if len(filas) == limite else None}

    @app.get("/api/eventos/{evento_id}", tags=["api"], dependencies=[Depends(api)])
    def api_evento(evento_id: int):
        ev = s.almacen.evento(evento_id)
        if not ev:
            raise HTTPException(404, "No existe ese evento")
        return ev

    @app.get("/api/entregas", tags=["api"], dependencies=[Depends(api)])
    def api_entregas(estado: str | None = Query(None, pattern="^(" + "|".join(ESTADOS_ENTREGA) + ")$"),
                     destino: str | None = Query(None, max_length=40), limite: int = Query(50, ge=1, le=200),
                     antes_de: int | None = Query(None, ge=1)):
        filas = s.almacen.listar_entregas(estado, destino, limite, antes_de)
        return {"entregas": filas, "siguiente": filas[-1]["id"] if len(filas) == limite else None}

    @app.post("/api/entregas/{entrega_id}/reenviar", tags=["api"], dependencies=[Depends(api)])
    def api_reenviar(entrega_id: int):
        _entrega_o_404(entrega_id)
        if not s.almacen.reenviar(entrega_id, s.reloj.ahora()):
            raise HTTPException(409, "Solo se reenvían entregas fallidas o ya enviadas")
        avisar_worker()
        return {"ok": True, "entrega": entrega_id}

    @app.post("/api/fallidas/reenviar", tags=["api"], dependencies=[Depends(api)])
    def api_reenviar_fallidas(destino: str | None = Query(None, max_length=40)):
        n = s.almacen.reenviar_fallidas(s.reloj.ahora(), destino)
        avisar_worker()
        return {"ok": True, "reenviadas": n}

    @app.post("/api/procesar", tags=["api"], dependencies=[Depends(api)],
              summary="Procesar la cola ahora (para un cron externo si WORKER_EN_SERVIDOR=no)")
    async def api_procesar():
        return await asyncio.to_thread(procesar, s)

    # ------------------------------------------------------------------------------ panel HTML
    @app.get("/admin", response_class=HTMLResponse, dependencies=[Depends(panel)], include_in_schema=False)
    def admin(origen: str = Query("", max_length=40), estado: str = Query("", max_length=20),
              antes_de: int | None = Query(None, ge=1), aviso: str = Query("", max_length=200)):
        r = s.almacen.resumen()
        estado = estado if estado in ("ok", "pendiente", "fallida", "sin_reglas") else ""
        eventos = s.almacen.listar_eventos(origen or None, estado or None, 50, antes_de)
        tarjetas = "".join(f"<div class='t'><b>{_e(v)}</b><br>{_e(k)}</div>" for k, v in [
            ("eventos", r["eventos"]), ("sin reglas", r["eventos_sin_reglas"]),
            ("enviadas", r["entregas"]["ok"]), ("en cola", r["entregas"]["pendiente"] + r["entregas"]["enviando"]),
            ("fallidas", r["entregas"]["fallida"])])
        destinos = "".join(f"<tr><td>{_e(d['destino'])}</td><td>{d['ok'] or 0}</td><td>{d['pendientes'] or 0}</td>"
                           f"<td>{d['fallidas'] or 0}</td></tr>" for d in r["por_destino"])
        opciones_origen = "".join(f"<option {'selected' if o == origen else ''}>{_e(o)}</option>"
                                  for o in s.reglas.origenes)
        opciones_estado = "".join(f"<option {'selected' if e == estado else ''}>{e}</option>"
                                  for e in ("ok", "pendiente", "fallida", "sin_reglas"))
        filas = "".join(
            f"<tr><td><a href='/admin/eventos/{ev['id']}'>{ev['id']}</a></td><td>{_e(_local(ev['recibido']))}</td>"
            f"<td>{_e(ev['origen'])}</td><td class='m'>{_e(ev['id_externo'][:40])}</td>"
            f"<td>{_estado_evento(ev)}</td></tr>" for ev in eventos)
        siguiente = (f"<p><a href='/admin?origen={_e(origen)}&estado={_e(estado)}&antes_de={eventos[-1]['id']}'>"
                     f"Más viejos</a></p>") if len(eventos) == 50 else ""
        cuerpo = (
            (f"<p class='aviso'>{_e(aviso)}</p>" if aviso else "")
            + f"<div class='ts'>{tarjetas}</div>"
            + "<p><a href='/admin/fallidas'>Ver fallidas (dead-letter)</a></p>"
            + (f"<h2>Por destino</h2><table><tr><th>Destino</th><th>Enviadas</th><th>En cola</th><th>Fallidas</th>"
               f"</tr>{destinos}</table>" if destinos else "")
            + "<h2>Eventos</h2><form method='get' action='/admin'>Origen <select name='origen'><option value=''>"
              f"todos</option>{opciones_origen}</select> Estado <select name='estado'><option value=''>todos</option>"
              f"{opciones_estado}</select> <button>Filtrar</button></form>"
            + "<table><tr><th>#</th><th>Recibido</th><th>Origen</th><th>Id externo</th><th>Entregas</th></tr>"
            + (filas or "<tr><td colspan='5'>Sin eventos todavía.</td></tr>") + "</table>" + siguiente)
        return _pagina("Conector: eventos", cuerpo)

    @app.get("/admin/eventos/{evento_id}", response_class=HTMLResponse, dependencies=[Depends(panel)],
             include_in_schema=False)
    def admin_evento(evento_id: int, aviso: str = Query("", max_length=200)):
        ev = s.almacen.evento(evento_id)
        if not ev:
            raise HTTPException(404, "No existe ese evento")
        bloques = []
        for e in ev["entregas"]:
            intentos = "".join(
                f"<tr><td>{_e(_local(i['momento']))}</td><td>{_e(i['resultado'])}</td><td>{_e(i['status'] or '')}"
                f"</td><td>{_e(i['ms'] if i['ms'] is not None else '')}</td><td class='m'>{_e(i['detalle'] or '')}"
                f"</td></tr>" for i in e["intentos_detalle"])
            boton = _boton_reenviar(e["id"], csrf, f"/admin/eventos/{evento_id}") \
                if e["estado"] in ("fallida", "ok") else ""
            bloques.append(
                f"<h3>Entrega {e['id']}: {_e(e['regla'])} → {_e(e['destino'])} <span class='e {e['estado']}'>"
                f"{_e(e['estado'])}</span></h3><p>Intentos {e['intentos']}/{e['max_intentos']}. Próximo: "
                f"{_e(_local(e['proximo']) if e['estado'] == 'pendiente' else '-')}. {boton}</p>"
                f"<details><summary>Datos que se mandan</summary><pre>{_e(json.dumps(e['datos'], ensure_ascii=False, indent=2))}"
                f"</pre></details><table><tr><th>Momento</th><th>Resultado</th><th>Status</th><th>ms</th>"
                f"<th>Detalle</th></tr>{intentos}</table>")
        cuerpo = (
            (f"<p class='aviso'>{_e(aviso)}</p>" if aviso else "")
            + f"<p><a href='/admin'>← Eventos</a></p><p>Origen <b>{_e(ev['origen'])}</b>, id externo "
              f"<span class='m'>{_e(ev['id_externo'])}</span>, recibido {_e(_local(ev['recibido']))}.</p>"
            + ("".join(bloques) or "<p>Ninguna regla aplicó a este evento.</p>")
            + f"<h3>Cuerpo recibido</h3><pre>{_e(json.dumps(ev['cuerpo'], ensure_ascii=False, indent=2))}</pre>"
            + f"<h3>Encabezados (sin firmas ni tokens)</h3><pre>"
              f"{_e(json.dumps(ev['encabezados'], ensure_ascii=False, indent=2))}</pre>")
        return _pagina(f"Evento {evento_id}", cuerpo)

    @app.get("/admin/fallidas", response_class=HTMLResponse, dependencies=[Depends(panel)], include_in_schema=False)
    def admin_fallidas(destino: str = Query("", max_length=40), aviso: str = Query("", max_length=200)):
        filas = s.almacen.listar_entregas("fallida", destino or None, 200)
        tabla = "".join(
            f"<tr><td>{f['id']}</td><td><a href='/admin/eventos/{f['evento_id']}'>{f['evento_id']}</a></td>"
            f"<td>{_e(f['origen'])}</td><td>{_e(f['regla'])}</td><td>{_e(f['destino'])}</td>"
            f"<td>{_e(_local(f['actualizado']))}</td><td class='m'>{_e((f['ultimo_error'] or '')[:200])}</td>"
            f"<td>{_boton_reenviar(f['id'], csrf, '/admin/fallidas')}</td></tr>" for f in filas)
        masivo = (f"<form method='post' action='/admin/fallidas/reenviar'><input type='hidden' name='csrf' "
                  f"value='{csrf}'><input type='hidden' name='destino' value='{_e(destino)}'>"
                  f"<button>Reenviar todas{' de ' + _e(destino) if destino else ''}</button></form>") if filas else ""
        cuerpo = ((f"<p class='aviso'>{_e(aviso)}</p>" if aviso else "")
                  + "<p><a href='/admin'>← Eventos</a></p><p>Entregas que no se pudieron mandar (error definitivo o "
                    "sin intentos). Arreglar la causa (URL, token, permisos) y reenviar.</p>" + masivo
                  + "<table><tr><th>#</th><th>Evento</th><th>Origen</th><th>Regla</th><th>Destino</th><th>Último "
                    "intento</th><th>Error</th><th></th></tr>"
                  + (tabla or "<tr><td colspan='8'>No hay fallidas.</td></tr>") + "</table>")
        return _pagina("Fallidas", cuerpo)

    def _csrf_ok(token: str) -> None:
        if not secrets.compare_digest(token.encode("utf-8", "replace"), csrf.encode()):
            raise HTTPException(403, "Formulario vencido: recargá la página")

    @app.post("/admin/entregas/{entrega_id}/reenviar", dependencies=[Depends(panel)], include_in_schema=False)
    def admin_reenviar(entrega_id: int, token: str = Form("", alias="csrf"), volver: str = Form("/admin")):
        _csrf_ok(token)
        _entrega_o_404(entrega_id)
        ok = s.almacen.reenviar(entrega_id, s.reloj.ahora())
        if ok:
            avisar_worker()
        volver = volver if volver.startswith("/admin") and "//" not in volver and "\\" not in volver else "/admin"
        aviso = f"Entrega {entrega_id} reenviada a la cola" if ok else "Esa entrega ya está en la cola"
        return RedirectResponse(f"{volver}?aviso={_url(aviso)}", status_code=303)

    @app.post("/admin/fallidas/reenviar", dependencies=[Depends(panel)], include_in_schema=False)
    def admin_reenviar_fallidas(token: str = Form("", alias="csrf"), destino: str = Form("", max_length=40)):
        _csrf_ok(token)
        n = s.almacen.reenviar_fallidas(s.reloj.ahora(), destino or None)
        avisar_worker()
        return RedirectResponse(f"/admin/fallidas?aviso={_url(f'{n} entrega(s) reenviadas a la cola')}",
                                status_code=303)

    def _local(texto: str | None) -> str:
        return local(texto, c.zona_horaria)

    return app


# ---------------------------------------------------------------------------------------------- ayudas HTML
def _e(valor) -> str:
    return html.escape("" if valor is None else str(valor), quote=True)


def _url(texto: str) -> str:
    from urllib.parse import quote  # noqa: PLC0415

    return quote(texto, safe="")


def _estado_evento(ev: dict) -> str:
    if ev["estado"] == "sin_reglas":
        return "<span class='e sin_reglas'>sin reglas</span>"
    partes = []
    if ev["ok"]:
        partes.append(f"<span class='e ok'>{ev['ok']} ok</span>")
    if ev["pendientes"]:
        partes.append(f"<span class='e pendiente'>{ev['pendientes']} en cola</span>")
    if ev["fallidas"]:
        partes.append(f"<span class='e fallida'>{ev['fallidas']} fallida(s)</span>")
    return " ".join(partes)


def _boton_reenviar(entrega_id: int, csrf: str, volver: str) -> str:
    return (f"<form class='i' method='post' action='/admin/entregas/{entrega_id}/reenviar'>"
            f"<input type='hidden' name='csrf' value='{csrf}'><input type='hidden' name='volver' value='{_e(volver)}'>"
            f"<button>Reenviar</button></form>")


def _pagina(titulo: str, cuerpo: str) -> str:
    return f"""<!doctype html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>{_e(titulo)}</title><style>
body{{font-family:system-ui,sans-serif;margin:0 auto;max-width:1100px;padding:16px;color:#1d2430;background:#f6f7f9}}
h1{{font-size:1.3rem}} h2{{font-size:1.1rem;margin-top:1.6rem}} h3{{font-size:1rem;margin-top:1.4rem}}
table{{border-collapse:collapse;width:100%;background:#fff;font-size:.9rem}}
th,td{{border-bottom:1px solid #e3e6ea;padding:6px 8px;text-align:left;vertical-align:top}}
pre{{background:#fff;border:1px solid #e3e6ea;padding:10px;overflow:auto;max-height:360px;font-size:.85rem}}
.m{{font-family:ui-monospace,monospace;font-size:.82rem;word-break:break-all}}
.ts{{display:flex;gap:10px;flex-wrap:wrap}} .t{{background:#fff;border:1px solid #e3e6ea;padding:10px 14px;min-width:110px}}
.e{{padding:1px 6px;border-radius:3px;font-size:.8rem;white-space:nowrap}} .ok{{background:#dff3e4}}
.pendiente,.enviando{{background:#fff3cd}} .fallida{{background:#f8d7da}} .sin_reglas{{background:#e9ecef}}
.aviso{{background:#e7f1ff;padding:8px 10px}} form.i{{display:inline}} button{{cursor:pointer}}
{ESTILO_BASE}</style></head><body><h1>{_e(titulo)}</h1>{cuerpo}</body></html>"""


# ---------------------------------------------------------------------------------------------- worker
async def _bucle(s: Servicios, despertar: asyncio.Event) -> None:
    """Procesa la cola cada WORKER_CADA_SEG (o antes, si llega un evento o se reenvía algo). Purga una vez por hora."""
    ultima_purga = 0.0
    while True:
        try:
            await asyncio.to_thread(procesar, s)
            if time.monotonic() - ultima_purga > 3600:
                borrados = await asyncio.to_thread(s.almacen.purgar, s.reloj.ahora(), s.config.dias_retencion)
                if borrados:
                    log.info("Purga: %d evento(s) de más de %d días", borrados, s.config.dias_retencion)
                ultima_purga = time.monotonic()
            proxima = await asyncio.to_thread(s.almacen.proxima_espera, s.reloj.ahora())
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - el bucle no se muere por un error (ej. base bloqueada un momento)
            log.exception("Error en el bucle de la cola")
            proxima = None
        dormir = s.config.worker_cada_seg if proxima is None else min(s.config.worker_cada_seg, max(proxima, 0.2))
        try:
            await asyncio.wait_for(despertar.wait(), timeout=dormir)
        except asyncio.TimeoutError:
            pass
        despertar.clear()


def crear_app_por_defecto() -> FastAPI:
    """Para uvicorn: lee el .env (si existe) y arma todo."""
    from dotenv import load_dotenv  # noqa: PLC0415

    load_dotenv(Path.cwd() / ".env")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    silenciar_logs_con_secretos()
    return crear_app()


def silenciar_logs_con_secretos() -> None:
    """httpx loguea en INFO la URL completa de cada pedido: ahí viajan el token de Telegram (/bot<token>/) y la
    URL secreta de Slack. Se suben a WARNING (los errores de envío ya los loguea la cola sin secretos)."""
    for nombre in ("httpx", "httpcore"):
        logging.getLogger(nombre).setLevel(logging.WARNING)
