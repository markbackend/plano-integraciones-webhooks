"""SQLite: eventos recibidos, cola de entregas (una por regla y destino) e historial de intentos.

Estados de una entrega:
  pendiente -> enviando -> ok
                        -> pendiente (error transitorio: vuelve con `proximo` = ahora + espera)
                        -> fallida   (error definitivo o se agotaron los intentos: es la "dead-letter")
  fallida/ok --(botón reenviar)--> pendiente

- Idempotencia de ENTRADA: UNIQUE(origen, id_externo). El mismo aviso repetido por el proveedor no crea nada.
- Reclamo atómico: UPDATE ... WHERE id=(SELECT ...) AND estado='pendiente' RETURNING (SQLite >= 3.35). Dos
  procesos no toman la misma entrega (probado con hilos en las pruebas).
- Entregas "enviando" de un proceso que murió vuelven a la cola después de ENVIO_COLGADO_MIN minutos.
- Una conexión por operación (sirve con el threadpool de FastAPI y el worker en otro hilo), WAL y busy_timeout.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from .tiempo import a_texto

ESQUEMA = """
CREATE TABLE IF NOT EXISTS eventos (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    origen      TEXT NOT NULL,
    id_externo  TEXT NOT NULL,
    recibido    TEXT NOT NULL,
    cuerpo      TEXT NOT NULL,
    encabezados TEXT NOT NULL DEFAULT '{}',
    estado      TEXT NOT NULL CHECK (estado IN ('encolado', 'sin_reglas')),
    UNIQUE (origen, id_externo)
);
CREATE INDEX IF NOT EXISTS ix_eventos_recibido ON eventos (recibido);

CREATE TABLE IF NOT EXISTS entregas (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    evento_id     INTEGER NOT NULL REFERENCES eventos (id) ON DELETE CASCADE,
    regla         TEXT NOT NULL,
    destino       TEXT NOT NULL,
    datos         TEXT NOT NULL,
    clave         TEXT NOT NULL UNIQUE,
    estado        TEXT NOT NULL CHECK (estado IN ('pendiente', 'enviando', 'ok', 'fallida')),
    intentos      INTEGER NOT NULL DEFAULT 0,
    max_intentos  INTEGER NOT NULL,
    proximo       TEXT NOT NULL,
    tomado        TEXT,
    ultimo_status INTEGER,
    ultimo_error  TEXT,
    respuesta     TEXT,
    creado        TEXT NOT NULL,
    actualizado   TEXT NOT NULL,
    UNIQUE (evento_id, regla, destino)
);
CREATE INDEX IF NOT EXISTS ix_entregas_cola ON entregas (estado, proximo, id);
CREATE INDEX IF NOT EXISTS ix_entregas_evento ON entregas (evento_id);

CREATE TABLE IF NOT EXISTS intentos (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    entrega_id INTEGER NOT NULL REFERENCES entregas (id) ON DELETE CASCADE,
    momento    TEXT NOT NULL,
    resultado  TEXT NOT NULL,
    status     INTEGER,
    detalle    TEXT,
    ms         INTEGER
);
CREATE INDEX IF NOT EXISTS ix_intentos_entrega ON intentos (entrega_id);
"""

ESTADOS_ENTREGA = ("pendiente", "enviando", "ok", "fallida")
MAX_TEXTO_ERROR = 1000


@dataclass
class NuevaEntrega:
    regla: str
    destino: str
    datos: dict
    clave: str
    max_intentos: int


@dataclass
class Registro:
    evento_id: int
    nuevo: bool
    entregas: int


class Almacen:
    def __init__(self, ruta: str | Path):
        self.ruta = str(ruta)
        if self.ruta != ":memory:":
            Path(self.ruta).parent.mkdir(parents=True, exist_ok=True)
        with self._conexion() as c:
            c.executescript(ESQUEMA)

    @contextmanager
    def _conexion(self):
        c = sqlite3.connect(self.ruta, timeout=15)
        c.row_factory = sqlite3.Row
        try:
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA busy_timeout=15000")
            c.execute("PRAGMA foreign_keys=ON")
            yield c
            c.commit()
        except BaseException:
            c.rollback()
            raise
        finally:
            c.close()

    # ------------------------------------------------------------------------------------- entrada
    def registrar_evento(self, origen: str, id_externo: str, cuerpo: dict | list, encabezados: dict,
                         entregas: list[NuevaEntrega], ahora: datetime) -> Registro:
        """Guarda el evento y sus entregas en UNA transacción. Si ya existía (reintento del proveedor), no hace nada."""
        t = a_texto(ahora)
        with self._conexion() as c:
            c.execute("BEGIN IMMEDIATE")
            cur = c.execute(
                "INSERT INTO eventos (origen, id_externo, recibido, cuerpo, encabezados, estado) "
                "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (origen, id_externo) DO NOTHING",
                (origen, id_externo, t, json.dumps(cuerpo, ensure_ascii=False),
                 json.dumps(encabezados, ensure_ascii=False), "encolado" if entregas else "sin_reglas"))
            if cur.rowcount == 0:
                fila = c.execute("SELECT id FROM eventos WHERE origen = ? AND id_externo = ?",
                                 (origen, id_externo)).fetchone()
                return Registro(fila["id"], False, 0)
            evento_id = cur.lastrowid
            for e in entregas:
                c.execute(
                    "INSERT INTO entregas (evento_id, regla, destino, datos, clave, estado, max_intentos, proximo, "
                    "creado, actualizado) VALUES (?, ?, ?, ?, ?, 'pendiente', ?, ?, ?, ?)",
                    (evento_id, e.regla, e.destino, json.dumps(e.datos, ensure_ascii=False), e.clave,
                     e.max_intentos, t, t, t))
            return Registro(evento_id, True, len(entregas))

    # ------------------------------------------------------------------------------------- cola
    def reclamar(self, ahora: datetime, limite: int = 20) -> list[dict]:
        """Toma hasta `limite` entregas vencidas, de a una y en forma atómica (orden: más vieja primero)."""
        t = a_texto(ahora)
        tomadas = []
        with self._conexion() as c:
            for _ in range(limite):
                filas = c.execute(  # fetchall: con RETURNING hay que agotar el cursor antes del commit
                    "UPDATE entregas SET estado = 'enviando', tomado = ?, intentos = intentos + 1, actualizado = ? "
                    "WHERE id = (SELECT id FROM entregas WHERE estado = 'pendiente' AND proximo <= ? "
                    "            ORDER BY proximo, id LIMIT 1) "
                    "  AND estado = 'pendiente' RETURNING *", (t, t, t)).fetchall()
                if not filas:
                    break
                tomadas.append(self._entrega(filas[0]))
                c.commit()  # cada reclamo confirmado enseguida: otro proceso ya no la ve como pendiente
        return tomadas

    def marcar_ok(self, entrega_id: int, ahora: datetime, status: int | None, respuesta: str, ms: int) -> None:
        t = a_texto(ahora)
        with self._conexion() as c:
            c.execute("UPDATE entregas SET estado = 'ok', tomado = NULL, ultimo_status = ?, ultimo_error = NULL, "
                      "respuesta = ?, actualizado = ? WHERE id = ? AND estado = 'enviando'",
                      (status, respuesta[:MAX_TEXTO_ERROR], t, entrega_id))
            c.execute("INSERT INTO intentos (entrega_id, momento, resultado, status, detalle, ms) "
                      "VALUES (?, ?, 'ok', ?, ?, ?)", (entrega_id, t, status, respuesta[:MAX_TEXTO_ERROR], ms))

    def marcar_error(self, entrega_id: int, ahora: datetime, error: str, status: int | None, reintentable: bool,
                     espera_segundos: float, ms: int) -> str:
        """Devuelve el estado nuevo: 'pendiente' (se reintenta) o 'fallida' (dead-letter)."""
        t = a_texto(ahora)
        error = error[:MAX_TEXTO_ERROR]
        with self._conexion() as c:
            fila = c.execute("SELECT intentos, max_intentos FROM entregas WHERE id = ?", (entrega_id,)).fetchone()
            if fila is None:
                return "fallida"
            estado = "pendiente" if reintentable and fila["intentos"] < fila["max_intentos"] else "fallida"
            proximo = a_texto(ahora + timedelta(seconds=espera_segundos)) if estado == "pendiente" else t
            c.execute("UPDATE entregas SET estado = ?, tomado = NULL, proximo = ?, ultimo_status = ?, "
                      "ultimo_error = ?, actualizado = ? WHERE id = ? AND estado = 'enviando'",
                      (estado, proximo, status, error, t, entrega_id))
            resultado = "reintento" if estado == "pendiente" else "fallida"
            c.execute("INSERT INTO intentos (entrega_id, momento, resultado, status, detalle, ms) "
                      "VALUES (?, ?, ?, ?, ?, ?)", (entrega_id, t, resultado, status, error, ms))
            return estado

    def liberar_colgadas(self, ahora: datetime, minutos: int) -> int:
        """Entregas 'enviando' hace más de N minutos (el proceso murió a mitad): vuelven a la cola. Si ya gastaron
        todos sus intentos pasan a 'fallida': una entrega que tumba el proceso cada vez no se repite para siempre."""
        limite, t = a_texto(ahora - timedelta(minutes=minutos)), a_texto(ahora)
        error = f"Quedó colgada en 'enviando' más de {minutos} min (¿el proceso se cayó?)"
        with self._conexion() as c:
            filas = c.execute(
                "UPDATE entregas SET estado = CASE WHEN intentos >= max_intentos THEN 'fallida' ELSE 'pendiente' END, "
                "ultimo_error = CASE WHEN intentos >= max_intentos THEN ? ELSE ultimo_error END, "
                "tomado = NULL, proximo = ?, actualizado = ? "
                "WHERE estado = 'enviando' AND tomado < ? RETURNING id, estado", (error, t, t, limite)).fetchall()
            for f in filas:
                detalle = error + (": vuelve a la cola" if f["estado"] == "pendiente" else ": sin intentos, fallida")
                c.execute("INSERT INTO intentos (entrega_id, momento, resultado, detalle) VALUES (?, ?, ?, ?)",
                          (f["id"], t, "liberada" if f["estado"] == "pendiente" else "fallida", detalle))
            return len(filas)

    def reenviar(self, entrega_id: int, ahora: datetime) -> bool:
        """Botón 'reenviar': una entrega fallida (u ok, para mandarla de nuevo) vuelve a la cola con intentos en 0.
        Fallida: conserva la clave (el destino pudo haberla procesado a medias; así no duplica). Ok: clave nueva,
        porque si no Sheets ("la fila ya estaba") y las APIs con Idempotency-Key ignoran el reenvío."""
        t = a_texto(ahora)
        with self._conexion() as c:
            c.execute("BEGIN IMMEDIATE")
            fila = c.execute("SELECT clave, estado FROM entregas WHERE id = ?", (entrega_id,)).fetchone()
            clave = fila["clave"] if fila else ""
            if fila and fila["estado"] == "ok":
                clave = hashlib.sha256(f"{clave}|reenvio|{t}".encode()).hexdigest()[:40]
            cur = c.execute("UPDATE entregas SET estado = 'pendiente', intentos = 0, proximo = ?, actualizado = ?, "
                            "clave = ? WHERE id = ? AND estado IN ('fallida', 'ok')", (t, t, clave, entrega_id))
            if cur.rowcount:
                c.execute("INSERT INTO intentos (entrega_id, momento, resultado, detalle) "
                          "VALUES (?, ?, 'reenvio_manual', 'Reenviada a mano desde el panel')", (entrega_id, t))
            return cur.rowcount == 1

    def reenviar_fallidas(self, ahora: datetime, destino: str | None = None) -> int:
        t = a_texto(ahora)
        filtro, params = ("AND destino = ?", [destino]) if destino else ("", [])
        with self._conexion() as c:
            filas = c.execute(f"UPDATE entregas SET estado = 'pendiente', intentos = 0, proximo = ?, actualizado = ? "
                              f"WHERE estado = 'fallida' {filtro} RETURNING id", [t, t, *params]).fetchall()
            for f in filas:
                c.execute("INSERT INTO intentos (entrega_id, momento, resultado, detalle) "
                          "VALUES (?, ?, 'reenvio_manual', 'Reenvío masivo de fallidas')", (f["id"], t))
            return len(filas)

    # ------------------------------------------------------------------------------------- consultas
    @staticmethod
    def _entrega(fila: sqlite3.Row) -> dict:
        d = dict(fila)
        d["datos"] = json.loads(d["datos"])
        return d

    def entrega(self, entrega_id: int) -> dict | None:
        with self._conexion() as c:
            fila = c.execute("SELECT * FROM entregas WHERE id = ?", (entrega_id,)).fetchone()
            return self._entrega(fila) if fila else None

    def evento(self, evento_id: int) -> dict | None:
        with self._conexion() as c:
            fila = c.execute("SELECT * FROM eventos WHERE id = ?", (evento_id,)).fetchone()
            if not fila:
                return None
            ev = dict(fila)
            ev["cuerpo"], ev["encabezados"] = json.loads(ev["cuerpo"]), json.loads(ev["encabezados"])
            ev["entregas"] = [self._entrega(f) for f in c.execute(
                "SELECT * FROM entregas WHERE evento_id = ? ORDER BY id", (evento_id,))]
            for e in ev["entregas"]:
                e["intentos_detalle"] = [dict(f) for f in c.execute(
                    "SELECT momento, resultado, status, detalle, ms FROM intentos WHERE entrega_id = ? "
                    "ORDER BY id DESC LIMIT 50", (e["id"],))]
            return ev

    def listar_eventos(self, origen: str | None = None, estado: str | None = None, limite: int = 50,
                       antes_de: int | None = None) -> list[dict]:
        """Paginación por id (estable aunque lleguen eventos nuevos). estado: ok|pendiente|fallida|sin_reglas."""
        donde, params = [], []
        if origen:
            donde.append("e.origen = ?")
            params.append(origen)
        if antes_de:
            donde.append("e.id < ?")
            params.append(antes_de)
        if estado == "sin_reglas":
            donde.append("e.estado = 'sin_reglas'")
        elif estado == "fallida":
            donde.append("EXISTS (SELECT 1 FROM entregas x WHERE x.evento_id = e.id AND x.estado = 'fallida')")
        elif estado == "pendiente":
            donde.append("EXISTS (SELECT 1 FROM entregas x WHERE x.evento_id = e.id "
                         "AND x.estado IN ('pendiente', 'enviando'))")
        elif estado == "ok":
            donde.append("e.estado = 'encolado' AND NOT EXISTS (SELECT 1 FROM entregas x WHERE x.evento_id = e.id "
                         "AND x.estado != 'ok')")
        sql = ("SELECT e.id, e.origen, e.id_externo, e.recibido, e.estado, "
               "SUM(t.estado = 'ok') AS ok, SUM(t.estado IN ('pendiente', 'enviando')) AS pendientes, "
               "SUM(t.estado = 'fallida') AS fallidas, COUNT(t.id) AS entregas "
               "FROM eventos e LEFT JOIN entregas t ON t.evento_id = e.id "
               + ("WHERE " + " AND ".join(donde) if donde else "")
               + " GROUP BY e.id ORDER BY e.id DESC LIMIT ?")
        with self._conexion() as c:
            return [dict(f) for f in c.execute(sql, [*params, max(1, min(limite, 200))])]

    def listar_entregas(self, estado: str | None = None, destino: str | None = None, limite: int = 50,
                        antes_de: int | None = None) -> list[dict]:
        donde, params = [], []
        if estado:
            donde.append("t.estado = ?")
            params.append(estado)
        if destino:
            donde.append("t.destino = ?")
            params.append(destino)
        if antes_de:
            donde.append("t.id < ?")
            params.append(antes_de)
        sql = ("SELECT t.id, t.evento_id, t.regla, t.destino, t.estado, t.intentos, t.max_intentos, t.proximo, "
               "t.ultimo_status, t.ultimo_error, t.actualizado, e.origen, e.id_externo "
               "FROM entregas t JOIN eventos e ON e.id = t.evento_id "
               + ("WHERE " + " AND ".join(donde) if donde else "") + " ORDER BY t.id DESC LIMIT ?")
        with self._conexion() as c:
            return [dict(f) for f in c.execute(sql, [*params, max(1, min(limite, 200))])]

    def resumen(self) -> dict:
        with self._conexion() as c:
            entregas = {e: 0 for e in ESTADOS_ENTREGA}
            entregas.update({f["estado"]: f["n"] for f in c.execute(
                "SELECT estado, COUNT(*) AS n FROM entregas GROUP BY estado")})
            eventos = c.execute("SELECT COUNT(*) AS n, SUM(estado = 'sin_reglas') AS sin FROM eventos").fetchone()
            por_destino = [dict(f) for f in c.execute(
                "SELECT destino, SUM(estado = 'ok') AS ok, SUM(estado IN ('pendiente', 'enviando')) AS pendientes, "
                "SUM(estado = 'fallida') AS fallidas FROM entregas GROUP BY destino ORDER BY destino")]
            return {"eventos": eventos["n"] or 0, "eventos_sin_reglas": eventos["sin"] or 0, "entregas": entregas,
                    "por_destino": por_destino}

    def proxima_espera(self, ahora: datetime) -> float | None:
        """Segundos hasta la próxima entrega pendiente (None si no hay): el worker duerme lo justo."""
        with self._conexion() as c:
            fila = c.execute("SELECT MIN(proximo) AS p FROM entregas WHERE estado = 'pendiente'").fetchone()
        if not fila or not fila["p"]:
            return None
        return max(0.0, (datetime.fromisoformat(fila["p"]) - ahora).total_seconds())

    def purgar(self, ahora: datetime, dias: int) -> int:
        """Borra eventos viejos ya resueltos (sin entregas pendientes ni fallidas). Minimiza datos personales."""
        limite = a_texto(ahora - timedelta(days=dias))
        with self._conexion() as c:
            cur = c.execute(
                "DELETE FROM eventos WHERE recibido < ? AND NOT EXISTS (SELECT 1 FROM entregas t "
                "WHERE t.evento_id = eventos.id AND t.estado != 'ok')", (limite,))
            return cur.rowcount
