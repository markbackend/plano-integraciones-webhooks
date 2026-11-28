"""Reglas YAML: validación al arrancar, filtros (condiciones) y mapeo con plantillas."""

import pytest

from conector import reglas as R
from conector.conectores import escapar_slack

BASE = {
    "origenes": {"tienda": {"firma": "shopify", "secreto_env": "SECRETO"}},
    "destinos": {"canal": {"tipo": "slack", "url_env": "SLACK_URL"}},
    "reglas": [{"nombre": "r1", "origen": "tienda", "mapeo": {"texto": "hola"}, "destinos": ["canal"]}],
}


def _con(**cambios):
    datos = {k: (v.copy() if isinstance(v, dict) else list(v)) for k, v in BASE.items()}
    datos.update(cambios)
    return datos


def test_ejemplo_del_repo_es_valido(tmp_path):
    from tests.conftest import RAIZ
    c = R.cargar(RAIZ / "reglas.yaml")
    assert {"tienda", "pagos", "formulario"} <= set(c.origenes)
    assert len(c.reglas) == 5


@pytest.mark.parametrize("datos, mensaje", [
    (_con(reglas=[{"nombre": "r1", "origen": "otra", "destinos": ["canal"]}]), "origen 'otra'"),
    (_con(reglas=[{"nombre": "r1", "origen": "tienda", "destinos": ["nada"]}]), "destino 'nada'"),
    (_con(reglas=[{"nombre": "r1", "origen": "tienda", "destinos": ["canal"], "filtros": []}]), "filtros"),
    (_con(reglas=[{"nombre": "r1", "origen": "tienda", "destinos": ["canal"], "mapeo": {"t": "{{x|eval}}"}}]),
     "filtro de plantilla desconocido 'eval'"),
    (_con(origenes={"tienda": {"firma": "inventada", "secreto_env": "S"}}), "firma"),
    (_con(origenes={"tienda": {"firma": "shopify", "secreto_env": "mi-secreto-real"}}), "secreto_env"),
    (_con(destinos={"canal": {"tipo": "slack"}}), "le falta: url_env"),
    (_con(destinos={"canal": {"tipo": "sheets", "planilla_id_env": "S"}}), "columnas"),
    (_con(reglas=[{"nombre": "r1", "origen": "tienda", "destinos": ["canal"]},
                  {"nombre": "r1", "origen": "tienda", "destinos": ["canal"]}]), "dos reglas"),
    (_con(reglas=[{"nombre": "r1", "origen": "tienda", "destinos": []}]), "destinos"),
    (_con(origenes={"Tienda Grande": {"firma": "shopify", "secreto_env": "S"}}), "nombre inválido"),
])
def test_errores_de_configuracion_frenan_el_inicio(datos, mensaje):
    with pytest.raises(R.ErrorReglas) as e:
        R.desde_dict(datos)
    assert mensaje in str(e.value)


def test_yaml_roto_o_inexistente(tmp_path):
    roto = tmp_path / "r.yaml"
    roto.write_text("origenes: [\n", encoding="utf-8")
    with pytest.raises(R.ErrorReglas, match="no es un YAML"):
        R.cargar(roto)
    with pytest.raises(R.ErrorReglas, match="No existe"):
        R.cargar(tmp_path / "no.yaml")


def test_yaml_no_ejecuta_objetos_python(tmp_path):
    malo = tmp_path / "r.yaml"
    malo.write_text("origenes: !!python/object/apply:os.system ['echo hackeado']\n", encoding="utf-8")
    with pytest.raises(R.ErrorReglas):
        R.cargar(malo)


def test_variables_faltantes():
    c = R.desde_dict(BASE)
    assert c.variables_faltantes({"SECRETO": "x"}) == ["SLACK_URL"]


CTX = {"cuerpo": {"total": "150000.50", "estado": "Paid", "cliente": {"nombre": "José"}, "items": [{"t": "A"}, {"t": "B"}],
                  "tags": ["vip", "mayorista"], "vacio": "", "nulo": None, "cero": 0},
       "meta": {"encabezados": {"x-github-event": "push"}, "evento": {"id": "e1", "origen": "tienda"}}}


@pytest.mark.parametrize("campo, op, valor, esperado", [
    ("estado", "==", "paid", True),                 # sin importar mayúsculas
    ("total", "==", 150000.5, True),                # texto vs número
    ("total", ">=", 100000, True),
    ("total", "<", "100000", False),
    ("estado", ">", 1, False),                      # no numérico: no cumple
    ("cliente.nombre", "contiene", "jos", True),
    ("tags", "contiene", "VIP", True),              # en listas: elemento igual
    ("tags", "no_contiene", "minorista", True),
    ("estado", "en", ["paid", "pending"], True),
    ("estado", "no_en", ["refunded"], True),
    ("items.1.t", "==", "B", True),
    ("items.5.t", "==", "B", False),                # índice fuera de rango
    ("items.-1.t", "==", "B", True),
    ("vacio", "existe", None, False),
    ("nulo", "no_existe", None, True),
    ("cero", "existe", None, True),                 # 0 existe
    ("no.hay", "!=", "x", False),                   # campo ausente: ninguna comparación cumple
    ("$encabezados.x-github-event", "==", "push", True),
    ("cliente.nombre", "empieza", "jo", True),
])
def test_condiciones(campo, op, valor, esperado):
    assert R.cumple(R.Condicion(campo=campo, op=op, valor=valor), CTX) is esperado


def test_regla_filtro_y_alguno_e_inactiva():
    regla = R.Regla(nombre="r", origen="o", destinos=["d"],
                    filtro=[R.Condicion(campo="total", op=">", valor=1)],
                    alguno=[R.Condicion(campo="estado", op="==", valor="x"),
                            R.Condicion(campo="tags", op="contiene", valor="vip")])
    assert R.aplica(regla, CTX)
    regla.alguno = [R.Condicion(campo="estado", op="==", valor="x")]
    assert not R.aplica(regla, CTX)
    regla.alguno, regla.activa = [], False
    assert not R.aplica(regla, CTX)


def test_mapeo_textos_tipos_y_filtros():
    plantilla = {
        "texto": "Pedido de {{cliente.nombre|mayus}} por $ {{total}}",
        "total": "{{total|numero}}",
        "entero": "{{total|entero}}",
        "items": "{{items}}",
        "cantidad": "{{items|cantidad}}",
        "falta": "{{no.existe}}",
        "defecto": "{{no.existe|defecto:sin dato}}",
        "corto": "{{cliente.nombre|recortar:2}}",
        "fijo": 42,
        "lista": ["{{evento_no}}", "{{$evento.id}}"],
        "json": "{{cliente|json}}",
    }
    r = R.renderizar(plantilla, CTX)
    assert r["texto"] == "Pedido de JOSÉ por $ 150000.50"
    assert r["total"] == 150000.5 and r["entero"] == 150000
    assert r["items"] == [{"t": "A"}, {"t": "B"}] and r["cantidad"] == 2
    assert r["falta"] is None and r["defecto"] == "sin dato" and r["corto"] == "Jo"
    assert r["fijo"] == 42 and r["lista"] == [None, "e1"]
    assert r["json"] == '{"nombre": "José"}'


def test_plantilla_no_ejecuta_codigo():
    r = R.renderizar("{{__class__.__mro__}} {{cliente.__dict__}}", CTX)
    assert r == " "


def test_fecha_local_convierte_a_argentina():
    ctx = {"cuerpo": {"f": "2026-11-28T15:00:00+00:00"}}
    assert R.renderizar("{{f|fecha_local}}", ctx) == "28/11/2026 12:00:00"


@pytest.mark.parametrize("valor", ["2026-11-28T15:00:00Z", "2026-11-28T15:00:00", 1795878000, "1795878000",
                                   "2026-11-28T12:00:00-03:00"])
def test_fecha_local_acepta_z_sin_zona_y_unix(valor):
    # Sin zona se toma UTC (no la hora de la PC del servidor); Unix: el 'created' de Stripe.
    assert R.renderizar("{{f|fecha_local}}", {"cuerpo": {"f": valor}}) == "28/11/2026 12:00:00"


def test_fecha_local_con_texto_raro_lo_deja_igual():
    assert R.renderizar("{{f|fecha_local}}", {"cuerpo": {"f": "mañana"}}) == "mañana"


def test_escape_de_slack_solo_en_valores():
    ctx = {"cuerpo": {"n": "<!channel> & <http://malo|clic>"}}
    r = R.renderizar("Cliente: {{n}} <https://panel|ver>", ctx, escapar=escapar_slack)
    assert r == "Cliente: &lt;!channel&gt; &amp; &lt;http://malo|clic&gt; <https://panel|ver>"
