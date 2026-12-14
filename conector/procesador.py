"""Lógica central, sin HTTP de FastAPI: recibir un webhook y procesar la cola.

recibir():  origen conocido -> firma -> cuerpo -> id del evento -> reglas (filtro + mapeo) -> evento y entregas
            guardados en una transacción -> respuesta rápida. No llama a ningún destino (Shopify corta a los 5 s,
            Slack a los 3 s): eso lo hace la cola.
procesar(): toma entregas vencidas, llama al conector, y según el resultado: ok, reintento con backoff
            exponencial + jitter (respetando Retry-After) o fallida (dead-letter, para revisar y reenviar).
"""

from __future__ import annotations

import hashlib
import json
import logging
import random
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Mapping
from urllib.parse import parse_qsl

import httpx

from . import reglas as R
from .almacen import Almacen, NuevaEntrega
from .conectores import Conector, ErrorEnvio, FabricaSMTP, crear_conector, escapar_slack, medir, smtp_real
from .config import Config
from .firmas import problema_secreto, verificar
from .tiempo import Reloj, a_texto

log = logging.getLogger("conector")

ENCABEZADOS_SENSIBLES = re.compile(r"authorization|cookie|signature|hmac|token|secret|firma|api-key|password",
                                   re.IGNORECASE)
MAX_ID_EXTERNO = 200
MAX_PROFUNDIDAD = 64  # ningún proveedor anida tanto; más niveles es un cuerpo roto o malicioso


@dataclass
class Respuesta:
    status: int
    cuerpo: dict | str
    texto_plano: bool = False


@dataclass
class Servicios:
    config: Config
    reglas: R.Configuracion
    almacen: Almacen
    reloj: Reloj
    http: httpx.Client
    fabrica_smtp: FabricaSMTP = smtp_real
    token_google: Callable[[], str] | None = None
    azar: random.Random = field(default_factory=random.Random)
    _conectores: dict[str, Conector | ErrorEnvio] = field(default_factory=dict)

    def conector(self, destino: str) -> Conector:
        """Se arma la primera vez que se usa. Si falta configuración, el error queda en la entrega (no frena todo)."""
        if destino not in self._conectores:
            d = self.reglas.destinos.get(destino)
            try:
                if d is None:
                    raise ErrorEnvio(f"el destino '{destino}' ya no está en reglas.yaml", reintentable=False)
                self._conectores[destino] = crear_conector(destino, d, self.config, self.http, self.fabrica_smtp,
                                                           self.token_google, self.reloj.ahora)
            except ErrorEnvio as e:
                self._conectores[destino] = e
        c = self._conectores[destino]
        if isinstance(c, ErrorEnvio):
            raise c
        return c


# ------------------------------------------------------------------------------------------ entrada
class TipoNoSoportado(ValueError):
    pass


def _cuerpo(crudo: bytes, tipo: str) -> dict | list:
    tipo = (tipo or "").split(";")[0].strip().lower()
    if tipo == "application/x-www-form-urlencoded":
        # Ej.: el "ping" de WooCommerce al crear el webhook (webhook_id=12).
        return dict(parse_qsl(crudo.decode("utf-8", "replace"), keep_blank_values=True))
    if tipo and tipo != "application/json" and not tipo.endswith("+json"):
        raise TipoNoSoportado("tipo de contenido no soportado (se acepta JSON o formulario)")
    try:
        datos = json.loads(crudo.decode("utf-8")) if crudo.strip() else {}
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("el cuerpo no es JSON válido") from None
    except RecursionError:  # no es ValueError: sin esto, un JSON muy anidado daba 500
        raise ValueError("el cuerpo JSON está demasiado anidado") from None
    if not isinstance(datos, (dict, list)):
        raise ValueError("el cuerpo tiene que ser un objeto o una lista JSON")
    if _profundidad(datos) > MAX_PROFUNDIDAD:
        raise ValueError("el cuerpo JSON está demasiado anidado")
    return datos


def _profundidad(datos) -> int:
    """Niveles de anidamiento, sin recursión (guardar un JSON de ~1000 niveles también lanza RecursionError)."""
    maxima, pila = 0, [(datos, 1)]
    while pila:
        actual, nivel = pila.pop()
        maxima = max(maxima, nivel)
        hijos = actual.values() if isinstance(actual, dict) else actual if isinstance(actual, list) else ()
        pila.extend((h, nivel + 1) for h in hijos if isinstance(h, (dict, list)))
    return maxima


def id_del_evento(origen: R.Origen, cuerpo: dict | list, encabezados: Mapping[str, str], crudo: bytes) -> str:
    """Id único para no procesar dos veces el mismo aviso. Si no viene, hash del cuerpo (un reintento idéntico
    del proveedor da el mismo hash; dos avisos distintos, hashes distintos)."""
    spec = origen.id_evento or R.ID_POR_ESQUEMA.get(origen.firma, "")
    valor = None
    if spec.startswith("encabezado:"):
        valor = encabezados.get(spec.split(":", 1)[1].lower())
    elif spec.startswith("campo:"):
        v = R.obtener({"cuerpo": cuerpo}, spec.split(":", 1)[1])
        valor = None if v is R._FALTA or isinstance(v, (dict, list)) else v
    if valor is None or str(valor).strip() == "":
        return "sha256:" + hashlib.sha256(crudo).hexdigest()
    texto = str(valor).strip()
    if len(texto) > MAX_ID_EXTERNO:  # recortarlo juntaría dos ids distintos con el mismo comienzo
        return "sha256:" + hashlib.sha256(texto.encode()).hexdigest()
    return texto


def clave_entrega(origen: str, id_externo: str, regla: str, destino: str) -> str:
    return hashlib.sha256(f"{origen}|{id_externo}|{regla}|{destino}".encode()).hexdigest()[:40]


def recibir(s: Servicios, origen_nombre: str, crudo: bytes, encabezados: Mapping[str, str],
            consulta: Mapping[str, str] | None = None) -> Respuesta:
    h = {k.lower(): v for k, v in encabezados.items()}
    origen = s.reglas.origenes.get(origen_nombre)
    if origen is None:
        return Respuesta(404, {"detail": "Origen desconocido"})
    secreto = s.config.valor(origen.secreto_env)
    if not secreto:
        log.error("Origen '%s' sin secreto: %s", origen_nombre,
                  problema_secreto(origen.firma, "", origen.secreto_env))
        return Respuesta(503, {"detail": "Origen sin configurar"})  # 503: el proveedor reintenta más tarde
    ahora = s.reloj.ahora()
    resultado = verificar(origen.firma, crudo, h, secreto, ahora, origen.opciones_firma(), consulta)
    if not resultado.ok:
        log.warning("Webhook rechazado de '%s': %s", origen_nombre, resultado.motivo)
        problema = problema_secreto(origen.firma, secreto, origen.secreto_env, origen.opciones_firma())
        if problema:
            log.error("Origen '%s': %s", origen_nombre, problema)
        return Respuesta(401, {"detail": "Firma inválida"})  # el motivo va al log, no al que llama
    try:
        cuerpo = _cuerpo(crudo, h.get("content-type", ""))
    except TipoNoSoportado as e:
        return Respuesta(415, {"detail": str(e)})
    except ValueError as e:
        return Respuesta(400, {"detail": str(e)})

    # Slack: al registrar la URL manda un desafío firmado que hay que devolver.
    if origen.firma == "slack" and isinstance(cuerpo, dict) and cuerpo.get("type") == "url_verification":
        return Respuesta(200, str(cuerpo.get("challenge", ""))[:200], texto_plano=True)

    id_externo = id_del_evento(origen, cuerpo, h, crudo)
    guardados = {k: v[:300] for k, v in h.items() if not ENCABEZADOS_SENSIBLES.search(k)}
    contexto = {"cuerpo": cuerpo, "meta": {"encabezados": guardados, "consulta": dict(consulta or {}),
                                           "evento": {"id": id_externo, "origen": origen_nombre,
                                                      "recibido": a_texto(ahora)}}}
    entregas = []
    for regla in s.reglas.reglas:
        if regla.origen != origen_nombre or not R.aplica(regla, contexto):
            continue
        for destino in regla.destinos:
            d = s.reglas.destinos[destino]
            escapar = escapar_slack if d.tipo == "slack" else None
            datos = R.renderizar(regla.mapeo, contexto, s.config.zona_horaria, escapar) if regla.mapeo else cuerpo
            if not isinstance(datos, dict):
                datos = {"datos": datos}
            entregas.append(NuevaEntrega(regla.nombre, destino, datos,
                                         clave_entrega(origen_nombre, id_externo, regla.nombre, destino),
                                         d.max_intentos or s.config.max_intentos))
    reg = s.almacen.registrar_evento(origen_nombre, id_externo, cuerpo, guardados, entregas, ahora)
    if not reg.nuevo:
        log.info("Evento repetido de '%s' (%s): se ignora", origen_nombre, id_externo)
    else:
        log.info("Evento %s de '%s' (%s): %d entrega(s)", reg.evento_id, origen_nombre, id_externo, reg.entregas)
    return Respuesta(200, {"ok": True, "evento": reg.evento_id, "duplicado": not reg.nuevo,
                           "entregas": reg.entregas})


# ------------------------------------------------------------------------------------------ cola
def espera(s: Servicios, intentos: int, retry_after: float | None) -> float:
    """Backoff exponencial con 'equal jitter': base·2^(n-1), con tope, entre la mitad y el total.
    Si el destino pidió Retry-After, nunca antes de eso (también con tope)."""
    tope = float(s.config.espera_tope_seg)
    exp = min(tope, s.config.espera_base_seg * 2 ** max(0, intentos - 1))
    calculada = exp / 2 + s.azar.uniform(0, exp / 2)
    if retry_after is not None:
        calculada = max(calculada, min(retry_after, tope))
    return calculada


def procesar(s: Servicios, limite: int | None = None) -> dict:
    """Una pasada de la cola. Devuelve cuántas salieron bien, cuántas se reintentan y cuántas fallaron."""
    ahora = s.reloj.ahora()
    cuenta = {"ok": 0, "reintento": 0, "fallida": 0,
              "liberadas": s.almacen.liberar_colgadas(ahora, s.config.envio_colgado_min)}
    for e in s.almacen.reclamar(ahora, limite or s.config.lote):
        cronometro = medir()
        try:
            envio = s.conector(e["destino"]).enviar(e["datos"], e["clave"])
        except ErrorEnvio as err:
            demora = espera(s, e["intentos"], err.espera)
            estado = s.almacen.marcar_error(e["id"], s.reloj.ahora(), str(err), err.status, err.reintentable,
                                            demora, cronometro())
            cuenta["reintento" if estado == "pendiente" else "fallida"] += 1
            nivel = logging.WARNING if estado == "pendiente" else logging.ERROR
            log.log(nivel, "Entrega %s a '%s' intento %s/%s: %s -> %s", e["id"], e["destino"], e["intentos"],
                    e["max_intentos"], err, "reintento en %.0f s" % demora if estado == "pendiente" else "FALLIDA")
        except Exception as err:  # noqa: BLE001 - un bug en un conector no tiene que frenar la cola
            log.exception("Error inesperado en la entrega %s a '%s'", e["id"], e["destino"])
            demora = espera(s, e["intentos"], None)
            estado = s.almacen.marcar_error(e["id"], s.reloj.ahora(), f"error interno: {type(err).__name__}", None,
                                            True, demora, cronometro())
            cuenta["reintento" if estado == "pendiente" else "fallida"] += 1
        else:
            s.almacen.marcar_ok(e["id"], s.reloj.ahora(), envio.status, envio.respuesta, cronometro())
            cuenta["ok"] += 1
    return cuenta
