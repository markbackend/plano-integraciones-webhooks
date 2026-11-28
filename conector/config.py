"""Configuración desde variables de entorno (.env). Sin valores secretos por defecto."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Mapping
from zoneinfo import ZoneInfo


class ErrorConfig(Exception):
    pass


def _si(valor: str | None, defecto: bool) -> bool:
    if valor is None or valor.strip() == "":
        return defecto
    return valor.strip().lower() in ("si", "sí", "s", "true", "1", "yes")


def _entero(entorno: Mapping, nombre: str, defecto: int, minimo: int = 0, maximo: int = 10**9) -> int:
    texto = (entorno.get(nombre) or "").strip()
    if not texto:
        return defecto
    try:
        valor = int(texto)
    except ValueError:
        raise ErrorConfig(f"{nombre} tiene que ser un número entero (vale '{texto}')") from None
    if not minimo <= valor <= maximo:
        raise ErrorConfig(f"{nombre} tiene que estar entre {minimo} y {maximo} (vale {valor})")
    return valor


@dataclass
class Config:
    base_datos: str = "datos/conector.db"
    reglas: str = "reglas.yaml"
    zona_horaria: str = "America/Argentina/Buenos_Aires"
    admin_clave: str = ""
    simular_destinos: bool = False
    worker_en_servidor: bool = True
    worker_cada_seg: int = 5
    lote: int = 20
    max_intentos: int = 8
    espera_base_seg: int = 30
    espera_tope_seg: int = 3600
    envio_colgado_min: int = 10
    max_cuerpo_kb: int = 512
    dias_retencion: int = 30
    smtp_host: str = ""
    smtp_puerto: int = 587
    smtp_seguridad: str = "starttls"
    smtp_usuario: str = ""
    smtp_clave: str = ""
    smtp_remitente: str = ""
    hubspot_token: str = ""
    hubspot_url: str = "https://api.hubapi.com"
    telegram_token: str = ""
    google_credenciales: str = ""
    entorno: Mapping[str, str] = field(default_factory=dict, repr=False)  # para leer las *_env del YAML

    @classmethod
    def desde_entorno(cls, entorno: Mapping[str, str] | None = None) -> "Config":
        e = dict(os.environ if entorno is None else entorno)
        g = lambda n, d="": (e.get(n) or d).strip()  # noqa: E731
        c = cls(
            base_datos=g("BASE_DATOS", cls.base_datos),
            reglas=g("REGLAS", cls.reglas),
            zona_horaria=g("ZONA_HORARIA", cls.zona_horaria),
            admin_clave=g("ADMIN_CLAVE"),
            simular_destinos=_si(e.get("SIMULAR_DESTINOS"), False),
            worker_en_servidor=_si(e.get("WORKER_EN_SERVIDOR"), True),
            worker_cada_seg=_entero(e, "WORKER_CADA_SEG", 5, 1, 3600),
            lote=_entero(e, "LOTE", 20, 1, 500),
            max_intentos=_entero(e, "MAX_INTENTOS", 8, 1, 30),
            espera_base_seg=_entero(e, "ESPERA_BASE_SEG", 30, 1, 3600),
            espera_tope_seg=_entero(e, "ESPERA_TOPE_SEG", 3600, 1, 86400),
            envio_colgado_min=_entero(e, "ENVIO_COLGADO_MIN", 10, 1, 1440),
            max_cuerpo_kb=_entero(e, "MAX_CUERPO_KB", 512, 1, 20480),
            dias_retencion=_entero(e, "DIAS_RETENCION", 30, 1, 3650),
            smtp_host=g("SMTP_HOST"),
            smtp_puerto=_entero(e, "SMTP_PUERTO", 587, 1, 65535),
            smtp_seguridad=g("SMTP_SEGURIDAD", "starttls").lower(),
            smtp_usuario=g("SMTP_USUARIO"),
            smtp_clave=e.get("SMTP_CLAVE") or "",
            smtp_remitente=g("SMTP_REMITENTE"),
            hubspot_token=g("HUBSPOT_TOKEN"),
            hubspot_url=g("HUBSPOT_URL", cls.hubspot_url),
            telegram_token=g("TELEGRAM_TOKEN"),
            google_credenciales=g("GOOGLE_CREDENCIALES"),
            entorno=e,
        )
        c.validar()
        return c

    def validar(self) -> None:
        try:
            ZoneInfo(self.zona_horaria)
        except Exception:  # noqa: BLE001
            raise ErrorConfig(f"ZONA_HORARIA desconocida: {self.zona_horaria}") from None
        if self.smtp_seguridad not in ("starttls", "ssl", "ninguna"):
            raise ErrorConfig("SMTP_SEGURIDAD tiene que ser starttls, ssl o ninguna")
        if self.admin_clave and len(self.admin_clave) < 12:
            raise ErrorConfig("ADMIN_CLAVE tiene que tener 12 caracteres o más")
        if self.espera_tope_seg < self.espera_base_seg:
            raise ErrorConfig("ESPERA_TOPE_SEG no puede ser menor que ESPERA_BASE_SEG")

    def valor(self, nombre_env: str) -> str:
        """Valor de una variable nombrada en reglas.yaml (secreto_env, url_env...)."""
        return (self.entorno.get(nombre_env) or "").strip() if nombre_env else ""
