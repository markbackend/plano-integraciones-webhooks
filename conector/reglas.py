"""Reglas en YAML: orígenes (quién manda webhooks y cómo se firma), destinos y reglas (filtro + mapeo).

Se validan al arrancar con Pydantic: un error en reglas.yaml frena el inicio con un mensaje claro, en vez de
fallar con el primer webhook real. Los secretos NUNCA van en el YAML: se nombra la variable de entorno
(`secreto_env: SECRETO_TIENDA`) y el valor va en el .env.

Plantillas del mapeo: "Pedido {{order_number}} de {{customer.first_name|defecto:cliente}}".
  - Rutas con punto, índices de lista con número (line_items.0.title).
  - $encabezados.x-github-event, $evento.id, $evento.origen, $evento.recibido para datos del pedido HTTP.
  - Filtros: texto, numero, entero, mayus, minus, recortar:N, defecto:valor, json, fecha_local, cantidad.
  - Si el valor es SOLO una plantilla ("{{total_price|numero}}"), se conserva el tipo (número, lista, objeto).
No se usa Jinja ni eval: una plantilla no puede ejecutar código aunque el YAML lo edite otra persona.
"""

from __future__ import annotations

import json
import os
import re
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Callable, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .firmas import ALGORITMOS, ESQUEMAS
from .tiempo import local

TIPOS_DESTINO = ("http", "slack", "telegram", "sheets", "email", "hubspot")
OPERADORES = ("==", "!=", ">", ">=", "<", "<=", "contiene", "no_contiene", "empieza", "en", "no_en", "existe",
              "no_existe")
FILTROS = ("texto", "numero", "entero", "mayus", "minus", "recortar", "defecto", "json", "fecha_local", "cantidad")
_NOMBRE = r"^[a-z0-9_-]{1,40}$"
_ENV = r"^[A-Z][A-Z0-9_]{0,63}$"


class ErrorReglas(Exception):
    pass


class _Estricto(BaseModel):
    # Estricto con lo que escribimos nosotros: una clave mal escrita ("filtros:") es un error, no se ignora.
    model_config = ConfigDict(extra="forbid")


class Origen(_Estricto):
    firma: Literal[ESQUEMAS]  # type: ignore[valid-type]
    secreto_env: str = Field(pattern=_ENV)
    # De dónde sale el id único del evento (para no procesarlo dos veces): "encabezado:X-GitHub-Delivery",
    # "campo:id" o "campo:data.id". Vacío = el que corresponde al esquema; si no viene, hash del cuerpo.
    id_evento: str = ""
    # Solo esquemas hmac y token
    encabezado: str = ""
    algoritmo: Literal[tuple(ALGORITMOS)] = "sha256"  # type: ignore[valid-type]
    codificacion: Literal["hex", "base64"] = "hex"
    prefijo: str = ""
    encabezado_tiempo: str = ""
    tolerancia_segundos: int = Field(300, ge=30, le=3600)
    # Meta (WhatsApp, Instagram...): verificación GET con hub.challenge
    verify_token_env: str = Field("", pattern=r"^$|" + _ENV)

    @field_validator("id_evento")
    @classmethod
    def _id(cls, v: str) -> str:
        if v and not re.fullmatch(r"(encabezado|campo):[A-Za-z0-9_.\-]{1,100}", v):
            raise ValueError("usar 'encabezado:Nombre-Del-Encabezado' o 'campo:ruta.del.campo'")
        return v

    def opciones_firma(self) -> dict:
        return {"encabezado": self.encabezado, "algoritmo": self.algoritmo, "codificacion": self.codificacion,
                "prefijo": self.prefijo, "encabezado_tiempo": self.encabezado_tiempo,
                "tolerancia_segundos": self.tolerancia_segundos}


ID_POR_ESQUEMA = {
    "github": "encabezado:X-GitHub-Delivery",
    "shopify": "encabezado:X-Shopify-Webhook-Id",
    "woocommerce": "",  # X-WC-Webhook-Delivery-ID no sirve para dedupe (doc oficial): hash del cuerpo
    "stripe": "campo:id",
    "slack": "campo:event_id",
    "standard": "encabezado:webhook-id",
    "mercadopago": "campo:id",
    "token": "campo:update_id",
    "hmac": "campo:id",
}


class Destino(_Estricto):
    tipo: Literal[TIPOS_DESTINO]  # type: ignore[valid-type]
    # http / slack: URL en una variable de entorno (las URLs de Slack y de n8n son secretas)
    url_env: str = Field("", pattern=r"^$|" + _ENV)
    metodo: Literal["POST", "PUT", "PATCH"] = "POST"
    encabezados: dict[str, str] = {}
    encabezados_env: dict[str, str] = {}  # encabezado -> variable de entorno (ej. Authorization -> TOKEN_ERP)
    firmar_con_env: str = Field("", pattern=r"^$|" + _ENV)  # agrega X-Firma t=..,v1=.. con ese secreto
    # telegram
    token_env: str = Field("", pattern=r"^$|" + _ENV)
    chat_id: str = ""
    # sheets
    planilla_id_env: str = Field("", pattern=r"^$|" + _ENV)
    hoja: str = "Hoja 1"
    columnas: list[str] = []
    # email (SMTP: servidor, usuario y clave en el .env)
    para: list[str] = []
    # hubspot
    # (token en HUBSPOT_TOKEN o en token_env)
    # Reintentos propios de este destino (si no, los generales del .env)
    max_intentos: int | None = Field(None, ge=1, le=30)
    timeout_segundos: float = Field(15, gt=0, le=120)

    @model_validator(mode="after")
    def _requeridos(self) -> "Destino":
        faltan = {
            "http": ["url_env"], "slack": ["url_env"], "telegram": ["chat_id"],
            "sheets": ["planilla_id_env", "columnas"], "email": ["para"], "hubspot": [],
        }[self.tipo]
        vacios = [c for c in faltan if not getattr(self, c)]
        if vacios:
            raise ValueError(f"al destino de tipo {self.tipo} le falta: {', '.join(vacios)}")
        return self


class Condicion(_Estricto):
    campo: str = Field(min_length=1, max_length=200)
    op: Literal[OPERADORES] = "=="  # type: ignore[valid-type]
    valor: Any = None


class Regla(_Estricto):
    nombre: str = Field(pattern=_NOMBRE)
    origen: str
    activa: bool = True
    filtro: list[Condicion] = []        # todas tienen que cumplirse (Y)
    alguno: list[Condicion] = []        # si hay, al menos una (O)
    mapeo: dict[str, Any] = {}
    destinos: list[str] = Field(min_length=1)


class Configuracion(_Estricto):
    origenes: dict[str, Origen]
    destinos: dict[str, Destino]
    reglas: list[Regla]

    @model_validator(mode="after")
    def _referencias(self) -> "Configuracion":
        for nombre in list(self.origenes) + list(self.destinos):
            if not re.fullmatch(_NOMBRE, nombre):
                raise ValueError(f"nombre inválido '{nombre}': usar minúsculas, números, - y _")
        vistos = set()
        for r in self.reglas:
            if r.nombre in vistos:
                raise ValueError(f"hay dos reglas con el nombre '{r.nombre}'")
            vistos.add(r.nombre)
            if r.origen not in self.origenes:
                raise ValueError(f"la regla '{r.nombre}' usa el origen '{r.origen}', que no está en 'origenes'")
            if len(set(r.destinos)) != len(r.destinos):
                raise ValueError(f"la regla '{r.nombre}' repite un destino")
            for d in r.destinos:
                if d not in self.destinos:
                    raise ValueError(f"la regla '{r.nombre}' usa el destino '{d}', que no está en 'destinos'")
            for filtro in _filtros_usados(r.mapeo):
                if filtro not in FILTROS:
                    raise ValueError(f"la regla '{r.nombre}' usa el filtro de plantilla desconocido '{filtro}' "
                                     f"(válidos: {', '.join(FILTROS)})")
        return self

    def variables_faltantes(self, entorno: dict | None = None) -> list[str]:
        """Variables de entorno nombradas en el YAML que no están cargadas (se avisa al arrancar)."""
        entorno = os.environ if entorno is None else entorno
        nombres = []
        for o in self.origenes.values():
            nombres += [o.secreto_env, o.verify_token_env]
        for d in self.destinos.values():
            nombres += [d.url_env, d.token_env, d.planilla_id_env, d.firmar_con_env, *d.encabezados_env.values()]
        return sorted({n for n in nombres if n and not entorno.get(n)})


def cargar(ruta: str | Path) -> Configuracion:
    ruta = Path(ruta)
    try:
        datos = yaml.safe_load(ruta.read_text(encoding="utf-8"))  # safe_load: nunca yaml.load (ejecuta objetos)
    except FileNotFoundError:
        raise ErrorReglas(f"No existe el archivo de reglas {ruta}") from None
    except yaml.YAMLError as e:
        raise ErrorReglas(f"{ruta} no es un YAML válido: {e}") from None
    return desde_dict(datos, str(ruta))


def desde_dict(datos: Any, nombre: str = "reglas") -> Configuracion:
    if not isinstance(datos, dict):
        raise ErrorReglas(f"{nombre}: tiene que tener 'origenes', 'destinos' y 'reglas'")
    try:
        return Configuracion.model_validate(datos)
    except ValueError as e:
        raise ErrorReglas(f"{nombre} tiene errores:\n{e}") from None


# --------------------------------------------------------------------------------------------- rutas y filtro
_FALTA = object()


def obtener(contexto: dict, ruta: str) -> Any:
    """'customer.first_name' / 'line_items.0.title' / '$encabezados.x-github-event'. Devuelve _FALTA si no está."""
    if ruta.startswith("$"):
        actual: Any = contexto.get("meta", {})
        ruta = ruta[1:]
    else:
        actual = contexto.get("cuerpo")
    for parte in ruta.split("."):
        if isinstance(actual, dict):
            if parte not in actual:
                return _FALTA
            actual = actual[parte]
        elif isinstance(actual, list) and parte.lstrip("-").isdigit():
            i = int(parte)
            if not -len(actual) <= i < len(actual):
                return _FALTA
            actual = actual[i]
        else:
            return _FALTA
    return actual


MAX_EXPONENTE = 30  # nadie manda montos de 10^30; "1e999999999" colgaría int() y "1e5000" rompe json.dumps


def _numero(valor: Any) -> Decimal | None:
    """Número o None. NaN, Infinity y exponentes absurdos son None: comparar un NaN lanza InvalidOperation
    y convertirlos a int lanza o cuelga (sería un 500 en el webhook y el proveedor reintentaría para siempre)."""
    if isinstance(valor, bool):
        return None
    try:
        if isinstance(valor, (int, Decimal)):
            n = Decimal(valor)
        elif isinstance(valor, float):
            n = Decimal(str(valor))
        elif isinstance(valor, str):
            n = Decimal(valor.strip())
        else:
            return None
    except (InvalidOperation, ValueError):
        return None
    if not n.is_finite() or (n and abs(n.adjusted()) > MAX_EXPONENTE):
        return None
    return n


def _igual(a: Any, b: Any) -> bool:
    na, nb = _numero(a), _numero(b)
    if na is not None and nb is not None:
        return na == nb  # "100.00" == 100
    if isinstance(a, str) and isinstance(b, str):
        return a.strip().casefold() == b.strip().casefold()
    return a == b


def cumple(c: Condicion, contexto: dict) -> bool:
    v = obtener(contexto, c.campo)
    if c.op == "existe":
        return v is not _FALTA and v is not None and v != ""
    if c.op == "no_existe":
        return v is _FALTA or v is None or v == ""
    if v is _FALTA:
        return False
    if c.op == "==":
        return _igual(v, c.valor)
    if c.op == "!=":
        return not _igual(v, c.valor)
    if c.op in (">", ">=", "<", "<="):
        a, b = _numero(v), _numero(c.valor)
        if a is None or b is None:
            return False
        return {">": a > b, ">=": a >= b, "<": a < b, "<=": a <= b}[c.op]
    texto = "" if v is None else (json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else str(v))
    if c.op in ("contiene", "no_contiene"):
        esta = str(c.valor).casefold() in texto.casefold() if not isinstance(v, list) else \
            any(_igual(x, c.valor) for x in v)
        return esta if c.op == "contiene" else not esta
    if c.op == "empieza":
        return texto.casefold().startswith(str(c.valor).casefold())
    if c.op in ("en", "no_en"):
        lista = c.valor if isinstance(c.valor, list) else [c.valor]
        esta = any(_igual(v, x) for x in lista)
        return esta if c.op == "en" else not esta
    return False


def aplica(regla: Regla, contexto: dict) -> bool:
    if not regla.activa:
        return False
    if not all(cumple(c, contexto) for c in regla.filtro):
        return False
    return not regla.alguno or any(cumple(c, contexto) for c in regla.alguno)


# --------------------------------------------------------------------------------------------- mapeo
_PLANTILLA = re.compile(r"\{\{\s*([^{}|]+?)\s*((?:\|[^{}|]+)*)\}\}")


def _filtros_usados(plantilla: Any) -> set[str]:
    if isinstance(plantilla, dict):
        return set().union(*(_filtros_usados(v) for v in plantilla.values())) if plantilla else set()
    if isinstance(plantilla, list):
        return set().union(*(_filtros_usados(v) for v in plantilla)) if plantilla else set()
    if not isinstance(plantilla, str):
        return set()
    return {f.strip().partition(":")[0] for m in _PLANTILLA.finditer(plantilla)
            for f in m.group(2).split("|") if f.strip()}


def _filtrar(valor: Any, filtros: str, zona: str) -> Any:
    for f in [x.strip() for x in filtros.split("|") if x.strip()]:
        nombre, _, arg = f.partition(":")
        if nombre == "defecto":
            if valor is _FALTA or valor is None or valor == "":
                valor = arg
        elif valor is _FALTA:
            continue
        elif nombre == "numero":
            n = _numero(valor)
            valor = None if n is None else (int(n) if n == n.to_integral_value() else float(n))
        elif nombre == "entero":
            n = _numero(valor)
            valor = None if n is None else int(n)
        elif nombre == "texto":
            valor = "" if valor is None else str(valor)
        elif nombre == "mayus":
            valor = str(valor).upper()
        elif nombre == "minus":
            valor = str(valor).lower()
        elif nombre == "recortar":
            valor = str(valor)[: int(arg) if arg.isdigit() else 100]
        elif nombre == "json":
            valor = json.dumps(valor, ensure_ascii=False)
        elif nombre == "cantidad":
            valor = len(valor) if isinstance(valor, (list, dict, str)) else 0
        elif nombre == "fecha_local":
            try:
                valor = local(str(valor), zona)
            except (ValueError, TypeError):
                pass
        else:
            raise ErrorReglas(f"filtro desconocido en la plantilla: {nombre}")
    return valor


def _como_texto(valor: Any) -> str:
    if valor is _FALTA or valor is None:
        return ""
    if isinstance(valor, bool):
        return "sí" if valor else "no"
    if isinstance(valor, (dict, list)):
        return json.dumps(valor, ensure_ascii=False)
    return str(valor)


def renderizar(plantilla: Any, contexto: dict, zona: str = "America/Argentina/Buenos_Aires",
               escapar: Callable[[str], str] | None = None) -> Any:
    """Aplica el mapeo. `escapar` se usa en los valores insertados en texto (Slack escapa &, < y >)."""
    if isinstance(plantilla, dict):
        return {k: renderizar(v, contexto, zona, escapar) for k, v in plantilla.items()}
    if isinstance(plantilla, list):
        return [renderizar(v, contexto, zona, escapar) for v in plantilla]
    if not isinstance(plantilla, str):
        return plantilla
    sola = _PLANTILLA.fullmatch(plantilla.strip())
    if sola:  # conserva el tipo
        valor = _filtrar(obtener(contexto, sola.group(1).strip()), sola.group(2), zona)
        if valor is _FALTA:
            return None
        if isinstance(valor, str) and escapar:
            return escapar(valor)
        return valor

    def reemplazo(m: re.Match) -> str:
        texto = _como_texto(_filtrar(obtener(contexto, m.group(1).strip()), m.group(2), zona))
        return escapar(texto) if escapar else texto

    return _PLANTILLA.sub(reemplazo, plantilla)
