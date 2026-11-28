"""Cola persistente: idempotencia de entrada, reintentos con backoff, Retry-After, dead-letter, reenvío,
entregas colgadas, concurrencia y purga."""

import json
import threading

from conector.almacen import Almacen, NuevaEntrega
from conector.procesador import espera, procesar, recibir
from conector.firmas import firmar
from tests.conftest import armar, pedido_shopify


def _recibir_pedido(s, reloj, numero=1001, total="150000.00", webhook_id=None):
    crudo = json.dumps(pedido_shopify(numero, total)).encode()
    h = {"content-type": "application/json", "x-shopify-webhook-id": webhook_id or f"wh-{numero}",
         **firmar("shopify", crudo, "secreto-shopify", int(reloj.ahora().timestamp()))}
    return recibir(s, "tienda", crudo, h)


def _entregas(s, estado=None):
    return s.almacen.listar_entregas(estado, limite=200)


def test_pedido_genera_una_entrega_por_regla_y_destino(entorno):
    s, sim, reloj = entorno
    r = _recibir_pedido(s, reloj)
    assert r.status == 200 and r.cuerpo["entregas"] == 4  # planilla + erp + slack + telegram
    assert procesar(s) == {"ok": 4, "reintento": 0, "fallida": 0, "liberadas": 0}
    assert len(sim.slack) == 1 and len(sim.telegram) == 1 and len(sim.http) == 1
    filas = sim.hojas["planilla-de-prueba-123/'Pedidos'"]
    assert filas[0] == ["clave", "pedido", "fecha", "cliente", "email", "total", "moneda", "productos"]
    assert filas[1][1:6] == [1001, "2026-11-28T10:00:00-03:00", "Ana Pérez", "ana@ejemplo.com", 150000]
    assert filas[1][7] == "Aire acondicionado 3000 fg (2 ítems en total)"


def test_pedido_chico_no_avisa_y_no_pagado_no_genera_nada(entorno):
    s, sim, reloj = entorno
    assert _recibir_pedido(s, reloj, 1, "5000").cuerpo["entregas"] == 2
    crudo = json.dumps(pedido_shopify(2, estado="pending")).encode()
    h = {"x-shopify-webhook-id": "x2", **firmar("shopify", crudo, "secreto-shopify", 0)}
    r = recibir(s, "tienda", crudo, h)
    assert r.cuerpo["entregas"] == 0
    assert s.almacen.listar_eventos(estado="sin_reglas")[0]["id"] == r.cuerpo["evento"]


def test_webhook_repetido_por_el_proveedor_se_procesa_una_vez(entorno):
    s, sim, reloj = entorno
    for _ in range(3):
        r = _recibir_pedido(s, reloj, webhook_id="mismo-id")
    assert r.cuerpo["duplicado"] is True and r.cuerpo["entregas"] == 0
    procesar(s)
    assert len(sim.slack) == 1 and s.almacen.resumen()["eventos"] == 1


def test_sin_id_se_deduplica_por_hash_del_cuerpo(tmp_path):
    s, sim, reloj = armar(tmp_path, reglas={
        "origenes": {"woo": {"firma": "woocommerce", "secreto_env": "SECRETO_SHOPIFY"}},
        "destinos": {"d": {"tipo": "http", "url_env": "ERP_URL"}},
        "reglas": [{"nombre": "r", "origen": "woo", "destinos": ["d"]}]})
    crudo = b'{"id": 5, "status": "processing"}'
    h = {"content-type": "application/json", **firmar("woocommerce", crudo, "secreto-shopify", 0)}
    a, b = recibir(s, "woo", crudo, h), recibir(s, "woo", crudo, h)
    assert a.cuerpo["evento"] == b.cuerpo["evento"] and b.cuerpo["duplicado"]
    crudo2 = b'{"id": 5, "status": "completed"}'
    c = recibir(s, "woo", crudo2, {"content-type": "application/json",
                                   **firmar("woocommerce", crudo2, "secreto-shopify", 0)})
    assert not c.cuerpo["duplicado"]


def test_error_transitorio_reintenta_con_backoff_creciente(entorno):
    s, sim, reloj = entorno
    _recibir_pedido(s, reloj, total="5000")  # planilla + erp
    sim.fallar("http", veces=3, status=503)
    esperas = []
    for _ in range(3):
        assert procesar(s)["reintento"] == 1
        e = [x for x in _entregas(s) if x["destino"] == "erp"][0]
        demora = (s.almacen.entrega(e["id"])["proximo"])
        esperas.append(demora)
        assert procesar(s)["ok"] == 0  # todavía no venció
        reloj.adelantar(4000)
    assert procesar(s)["ok"] == 1
    assert len(sim.http) == 1
    # 30 s, 60 s, 120 s de base con jitter: cada espera entre la mitad y el total
    assert 15 <= espera(s, 1, None) <= 30 and 60 <= espera(s, 3, None) <= 120
    assert espera(s, 20, None) <= 3600  # tope


def test_retry_after_del_destino_se_respeta(entorno):
    s, sim, reloj = entorno
    _recibir_pedido(s, reloj)
    sim.fallar("slack", veces=1, status=429, encabezados={"Retry-After": "900"})
    procesar(s)
    e = [x for x in _entregas(s) if x["destino"] == "slack_ventas"][0]
    reloj.adelantar(600)
    procesar(s)
    assert s.almacen.entrega(e["id"])["estado"] == "pendiente"  # 600 s < 900 s pedidos
    reloj.adelantar(301)
    procesar(s)
    assert s.almacen.entrega(e["id"])["estado"] == "ok"


def test_error_definitivo_va_directo_a_fallidas(entorno):
    s, sim, reloj = entorno
    _recibir_pedido(s, reloj)
    sim.fallar("slack", veces=1, status=404)
    assert procesar(s)["fallida"] == 1
    f = _entregas(s, "fallida")[0]
    assert f["destino"] == "slack_ventas" and f["intentos"] == 1 and "404" in f["ultimo_error"]


def test_se_agotan_los_intentos_y_queda_en_dead_letter_y_reenviar_la_recupera(tmp_path):
    s, sim, reloj = armar(tmp_path, {"MAX_INTENTOS": "3"})
    _recibir_pedido(s, reloj, total="5000")
    sim.fallar("sheets", veces=3, status="timeout")
    for _ in range(3):
        procesar(s)
        reloj.adelantar(4000)
    f = _entregas(s, "fallida")
    assert len(f) == 1 and f[0]["intentos"] == 3 and "no respondió a tiempo" in f[0]["ultimo_error"]
    assert s.almacen.reenviar(f[0]["id"], reloj.ahora())
    assert not s.almacen.reenviar(f[0]["id"], reloj.ahora())  # ya está en la cola
    assert procesar(s)["ok"] == 1
    detalle = s.almacen.evento(f[0]["evento_id"])
    historial = [i["resultado"] for e in detalle["entregas"] if e["id"] == f[0]["id"] for i in e["intentos_detalle"]]
    assert historial == ["ok", "reenvio_manual", "fallida", "reintento", "reintento"]


def test_reenviar_todas_las_fallidas_de_un_destino(entorno):
    s, sim, reloj = entorno
    for n in range(3):
        _recibir_pedido(s, reloj, numero=n)
    sim.fallar("slack", veces=3, status=410)
    sim.fallar("telegram", veces=3, status=400)
    procesar(s, limite=100)
    assert len(_entregas(s, "fallida")) == 6
    assert s.almacen.reenviar_fallidas(reloj.ahora(), "slack_ventas") == 3
    procesar(s)
    assert len(_entregas(s, "fallida")) == 3 and len(sim.slack) == 3


def test_entrega_colgada_de_un_proceso_caido_vuelve_a_la_cola(entorno):
    s, sim, reloj = entorno
    _recibir_pedido(s, reloj, total="5000")
    tomadas = s.almacen.reclamar(reloj.ahora(), 10)  # el proceso "muere" acá
    assert len(tomadas) == 2 and procesar(s)["ok"] == 0
    reloj.adelantar(11 * 60)
    r = procesar(s)
    assert r["liberadas"] == 2 and r["ok"] == 2


def test_dos_workers_no_toman_la_misma_entrega(tmp_path):
    a = Almacen(tmp_path / "c.db")
    from conector.tiempo import RelojFalso
    reloj = RelojFalso()
    for i in range(60):
        a.registrar_evento("o", f"e{i}", {}, {}, [NuevaEntrega("r", "d", {"i": i}, f"k{i}", 3)], reloj.ahora())
    tomadas, errores = [], []

    def trabajar():
        try:
            while lote := a.reclamar(reloj.ahora(), 5):
                tomadas.extend(e["id"] for e in lote)
        except Exception as e:  # noqa: BLE001
            errores.append(e)

    hilos = [threading.Thread(target=trabajar) for _ in range(4)]
    for h in hilos:
        h.start()
    for h in hilos:
        h.join()
    assert not errores
    assert len(tomadas) == 60 and len(set(tomadas)) == 60


def test_destino_borrado_del_yaml_y_destino_sin_configurar(tmp_path):
    s, sim, reloj = armar(tmp_path, {"SLACK_WEBHOOK_VENTAS": ""})
    _recibir_pedido(s, reloj)
    s.reglas.destinos.pop("telegram_duenio")
    procesar(s)
    errores = {f["destino"]: f["ultimo_error"] for f in _entregas(s, "fallida")}
    assert "ya no está en reglas.yaml" in errores["telegram_duenio"]
    assert "falta la URL" in errores["slack_ventas"]
    assert len(_entregas(s, "ok")) == 2  # lo demás salió igual


def test_bug_en_un_conector_no_frena_la_cola(entorno):
    s, sim, reloj = entorno
    _recibir_pedido(s, reloj, total="5000")

    class Roto:
        tipo = "http"

        def enviar(self, datos, clave):
            raise KeyError("bug")

    s._conectores["erp"] = Roto()
    r = procesar(s)
    assert r["ok"] == 1 and r["reintento"] == 1
    assert "error interno: KeyError" in [e for e in _entregas(s) if e["destino"] == "erp"][0]["ultimo_error"]


def test_purga_borra_solo_lo_viejo_y_entregado(tmp_path):
    s, sim, reloj = armar(tmp_path, {"MAX_INTENTOS": "1"})
    _recibir_pedido(s, reloj, numero=1, total="5000")
    sim.fallar("http", veces=1, status=500)
    procesar(s)  # planilla ok, erp fallida
    _recibir_pedido(s, reloj, numero=2, total="5000")
    procesar(s)  # todo ok
    reloj.adelantar(31 * 86400)
    _recibir_pedido(s, reloj, numero=3, total="5000")  # nuevo
    assert s.almacen.purgar(reloj.ahora(), 30) == 1
    ids = [e["id_externo"] for e in s.almacen.listar_eventos()]
    assert ids == ["wh-3", "wh-1"]  # el viejo con fallida se conserva


def test_cuerpo_con_acentos_y_emojis_se_guarda_igual(entorno):
    s, sim, reloj = entorno
    p = pedido_shopify(7)
    p["customer"]["first_name"] = "Ñandú 🎉"
    crudo = json.dumps(p, ensure_ascii=False).encode()
    h = {"x-shopify-webhook-id": "acentos", **firmar("shopify", crudo, "secreto-shopify", 0)}
    r = recibir(s, "tienda", crudo, h)
    procesar(s)
    assert s.almacen.evento(r.cuerpo["evento"])["cuerpo"]["customer"]["first_name"] == "Ñandú 🎉"
    assert "Ñandú 🎉" in sim.slack[0]["text"]
