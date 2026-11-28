"""Bugs encontrados en la revisión (cada prueba se escribió ANTES del arreglo y fallaba)."""

import json
from pathlib import Path

from conector import reglas as R
from conector.almacen import Almacen, NuevaEntrega
from conector.firmas import firmar
from conector.procesador import id_del_evento, procesar, recibir
from conector.tiempo import RelojFalso, local
from tests.conftest import RAIZ, armar, enviar, pedido_shopify


def _ctx(valor):
    return {"cuerpo": {"x": valor}, "meta": {}}


def _recibir(s, reloj, pedido, webhook_id="wh-r"):
    crudo = json.dumps(pedido).encode()
    h = {"content-type": "application/json", "x-shopify-webhook-id": webhook_id,
         **firmar("shopify", crudo, "secreto-shopify", int(reloj.ahora().timestamp()))}
    return recibir(s, "tienda", crudo, h)


# 1. Números no finitos o gigantes en el webhook tiraban una excepción al evaluar el filtro o el mapeo: el webhook
#    respondía 500, el evento no se guardaba y el proveedor reintentaba para siempre.
def test_nan_e_infinito_no_rompen_filtros_ni_mapeo():
    for texto in ("NaN", "sNaN", "Infinity", "-inf"):
        for op in ("==", ">=", "<", "en"):
            R.cumple(R.Condicion(campo="x", op=op, valor=100), _ctx(texto))  # no lanza
        assert R.renderizar({"a": "{{x|entero}}", "b": "{{x|numero}}"}, _ctx(texto)) == {"a": None, "b": None}


def test_exponente_gigante_no_cuelga_ni_rompe_el_json():
    assert R.renderizar({"a": "{{x|numero}}", "b": "{{x|entero}}"}, _ctx("1e5000")) == {"a": None, "b": None}
    assert R.renderizar({"a": "{{x|numero}}"}, _ctx("1e999999999")) == {"a": None}
    assert R.renderizar({"a": "{{x|numero}}"}, _ctx("12345.50")) == {"a": 12345.5}


def test_pedido_con_total_nan_se_guarda_igual(entorno):
    s, sim, reloj = entorno
    r = _recibir(s, reloj, pedido_shopify(total="NaN"))
    assert r.status == 200 and r.cuerpo["entregas"] == 2  # planilla + erp; el aviso de venta grande no aplica
    procesar(s)
    assert sim.http[0]["cuerpo"]["total"] is None


# 2. JSON anidado muy profundo: RecursionError (no es ValueError) -> 500 en vez de 400.
def test_json_demasiado_anidado_da_400(cliente):
    crudo = b'{"id": "x", "a": ' + b"[" * 5000 + b"]" * 5000 + b"}"
    r = enviar(cliente, "formulario", None, crudo=crudo)
    assert r.status_code == 400
    # ~900 niveles: json.loads lo acepta, pero guardarlo (json.dumps) lanzaba RecursionError
    crudo = b'{"id": "y", "a": ' + b"[" * 900 + b"]" * 900 + b"}"
    assert enviar(cliente, "formulario", None, crudo=crudo).status_code == 400
    crudo = b'{"id": "z", "email": "a@b.com", "a": [[[{"b": [1]}]]]}'
    assert enviar(cliente, "formulario", None, crudo=crudo).status_code == 200


# 3. Fechas en milisegundos Unix (JavaScript, muchas APIs) no se convertían y 'local' lanzaba ValueError.
def test_fecha_local_acepta_milisegundos_unix():
    assert local("1795878000000", "America/Argentina/Buenos_Aires") == "28/11/2026 12:00:00"
    assert R.renderizar({"f": "{{x|fecha_local}}"}, _ctx(1795878000000)) == {"f": "28/11/2026 12:00:00"}
    assert R.renderizar({"f": "{{x|fecha_local}}"}, _ctx(1795878000)) == {"f": "28/11/2026 12:00:00"}


# 4. Ids externos de más de 200 caracteres se recortaban: dos eventos distintos con el mismo comienzo se tomaban
#    como duplicados y el segundo se perdía.
def test_ids_largos_distintos_no_se_toman_como_duplicados():
    origen = R.Origen(firma="hmac", secreto_env="X", id_evento="campo:id")
    a = id_del_evento(origen, {"id": "p" * 250 + "A"}, {}, b"a")
    b = id_del_evento(origen, {"id": "p" * 250 + "B"}, {}, b"b")
    assert a != b and len(a) <= 200 and len(b) <= 200
    assert id_del_evento(origen, {"id": "corto"}, {}, b"") == "corto"


# 5. Una entrega que tumba el proceso cada vez (mensaje "veneno") volvía a la cola para siempre al liberarse,
#    aunque ya hubiera gastado todos sus intentos.
def test_entrega_colgada_sin_intentos_restantes_pasa_a_fallida(tmp_path):
    a, reloj = Almacen(tmp_path / "c.db"), RelojFalso()
    a.registrar_evento("o", "1", {}, {}, [NuevaEntrega("r", "d", {}, "k1", 2)], reloj.ahora())
    for _ in range(2):
        assert len(a.reclamar(reloj.ahora())) == 1  # el proceso "muere" con la entrega tomada
        reloj.adelantar(11 * 60)
        a.liberar_colgadas(reloj.ahora(), 10)
    e = a.entrega(1)
    assert e["estado"] == "fallida" and "colgada" in e["ultimo_error"]
    assert a.reclamar(reloj.ahora()) == []


# 6. "Reenviar" una entrega que ya salió bien no hacía nada en Sheets (la clave ya estaba en la columna A) ni en
#    APIs con Idempotency-Key: el panel decía "reenviada" pero el destino la ignoraba.
def test_reenviar_una_entrega_ok_la_manda_de_nuevo(entorno):
    s, sim, reloj = entorno
    _recibir(s, reloj, pedido_shopify(total="5000"))
    procesar(s)
    hoja = sim.hojas["planilla-de-prueba-123/'Pedidos'"]
    assert len(hoja) == 2 and len(sim.http) == 1
    for e in s.almacen.listar_entregas("ok"):
        assert s.almacen.reenviar(e["id"], reloj.ahora())
    assert procesar(s)["ok"] == 2
    assert len(hoja) == 3 and len(sim.http) == 2  # fila nueva y el ERP lo recibe como pedido nuevo
    assert hoja[1][0] != hoja[2][0]


def test_reenviar_una_fallida_conserva_la_clave(entorno):
    s, sim, reloj = entorno
    _recibir(s, reloj, pedido_shopify(total="5000"))
    sim.fallar("http", status=400)
    procesar(s)
    f = s.almacen.listar_entregas("fallida")[0]
    clave = s.almacen.entrega(f["id"])["clave"]
    s.almacen.reenviar(f["id"], reloj.ahora())
    assert s.almacen.entrega(f["id"])["clave"] == clave  # el destino puede haberla procesado a medias


# 7. Docker: .env.example fijaba BASE_DATOS=datos/conector.db y `docker run --env-file .env` pisa el
#    BASE_DATOS=/datos/conector.db de la imagen: la cola quedaba fuera del volumen y se perdía en cada deploy.
def test_env_example_no_pisa_la_base_del_volumen_de_docker():
    lineas = (RAIZ / ".env.example").read_text(encoding="utf-8").splitlines()
    assert not [x for x in lineas if x.strip().startswith("BASE_DATOS=")]
    assert "BASE_DATOS=/datos/conector.db" in (RAIZ / "Dockerfile").read_text(encoding="utf-8")
    assert "-e BASE_DATOS=/datos/conector.db" in Path(RAIZ / "README.md").read_text(encoding="utf-8")
