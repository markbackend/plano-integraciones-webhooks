"""Manda un webhook firmado a un conector que está corriendo, como lo haría el proveedor.

Uso:
  python enviar_webhook.py <origen> <archivo.json> [--url http://127.0.0.1:8000]

Toma el esquema de firma de reglas.yaml y el secreto del .env (la variable secreto_env del origen).
Sirve para probar reglas nuevas sin esperar a que Shopify, Stripe o el sitio del cliente manden algo.
"""

from __future__ import annotations

import argparse
import sys
import time
import uuid
from pathlib import Path

import httpx
from dotenv import load_dotenv

from conector import reglas as R
from conector.config import Config
from conector.firmas import firmar


def main() -> int:
    p = argparse.ArgumentParser(description="Manda un webhook firmado al conector")
    p.add_argument("origen", help="nombre del origen en reglas.yaml (ej. formulario)")
    p.add_argument("archivo", type=Path, help="JSON con el cuerpo del webhook")
    p.add_argument("--url", default="http://127.0.0.1:8000", help="dirección del conector")
    a = p.parse_args()

    load_dotenv(Path.cwd() / ".env")
    c = Config.desde_entorno()
    reglas = R.cargar(c.reglas)
    origen = reglas.origenes.get(a.origen)
    if origen is None:
        print(f"No existe el origen '{a.origen}'. Hay: {', '.join(reglas.origenes)}")
        return 2
    secreto = c.valor(origen.secreto_env)
    if not secreto:
        print(f"Falta {origen.secreto_env} en el .env")
        return 2
    cuerpo = a.archivo.read_bytes()
    encabezados = firmar(origen.firma, cuerpo, secreto, int(time.time()), origen.opciones_firma(),
                         id_mensaje=f"msg_{uuid.uuid4().hex[:12]}")
    encabezados["Content-Type"] = "application/json"
    r = httpx.post(f"{a.url.rstrip('/')}/webhooks/{a.origen}", content=cuerpo, headers=encabezados, timeout=15)
    print(r.status_code, r.text)
    return 0 if r.status_code == 200 else 1


if __name__ == "__main__":
    sys.exit(main())
