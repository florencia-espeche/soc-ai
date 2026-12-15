"""Base de datos SQLite: alertas, casos, análisis y decisiones del analista."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any, Iterator

from .config import SEVERIDADES
from .normalizar import Alerta, ahora, iso, leer_fecha, peor_severidad

ESQUEMA = """
CREATE TABLE IF NOT EXISTS casos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    clave TEXT NOT NULL, origen TEXT NOT NULL, titulo TEXT NOT NULL, regla_id TEXT NOT NULL,
    equipo TEXT NOT NULL, ip_origen TEXT NOT NULL, severidad TEXT NOT NULL,
    primera TEXT NOT NULL, ultima TEXT NOT NULL, cantidad INTEGER NOT NULL,
    estado TEXT NOT NULL CHECK (estado IN ('nuevo','en_cola','analizando','analizado','validado','error')),
    error TEXT NOT NULL DEFAULT '', creado TEXT NOT NULL, reintentar_desde TEXT NOT NULL DEFAULT '',
    intentos INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS casos_clave ON casos(clave, estado);
CREATE INDEX IF NOT EXISTS casos_estado ON casos(estado);
CREATE TABLE IF NOT EXISTS alertas (
    id TEXT PRIMARY KEY, caso_id INTEGER NOT NULL REFERENCES casos(id),
    momento TEXT NOT NULL, datos TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS alertas_caso ON alertas(caso_id, momento);
CREATE TABLE IF NOT EXISTS analisis (
    id INTEGER PRIMARY KEY AUTOINCREMENT, caso_id INTEGER NOT NULL REFERENCES casos(id),
    creado TEXT NOT NULL, motor TEXT NOT NULL, modelo TEXT NOT NULL, resultado TEXT NOT NULL, avisos TEXT NOT NULL,
    enviado TEXT NOT NULL, tokens_entrada INTEGER NOT NULL, tokens_salida INTEGER NOT NULL, costo REAL,
    segundos REAL NOT NULL, alertas_cubiertas INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS analisis_caso ON analisis(caso_id);
CREATE TABLE IF NOT EXISTS previas (
    caso_id INTEGER PRIMARY KEY REFERENCES casos(id), analista TEXT NOT NULL,
    veredicto TEXT NOT NULL, prioridad TEXT NOT NULL, creado TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS validaciones (
    id INTEGER PRIMARY KEY AUTOINCREMENT, caso_id INTEGER NOT NULL REFERENCES casos(id),
    analisis_id INTEGER REFERENCES analisis(id), analista TEXT NOT NULL, veredicto TEXT NOT NULL,
    prioridad TEXT NOT NULL, comentario TEXT NOT NULL, cuerpo TEXT NOT NULL, creado TEXT NOT NULL,
    vigente INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS validaciones_caso ON validaciones(caso_id);
CREATE TABLE IF NOT EXISTS valores (clave TEXT PRIMARY KEY, valor TEXT NOT NULL);
"""


class Conflicto(Exception):
    """El caso cambió y la operación ya no corresponde."""


def _alerta(datos: str) -> Alerta:
    return Alerta(**json.loads(datos))


class Base:
    def __init__(self, ruta: Path):
        ruta.parent.mkdir(parents=True, exist_ok=True)
        self.ruta = str(ruta)
        self._escritura = threading.Lock()
        with self._abrir() as c:
            c.execute("PRAGMA journal_mode=WAL")
            c.executescript(ESQUEMA)

    @contextmanager
    def _abrir(self) -> Iterator[sqlite3.Connection]:
        c = sqlite3.connect(self.ruta, timeout=30, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        try:
            yield c
        finally:
            c.close()

    @contextmanager
    def _escribir(self) -> Iterator[sqlite3.Connection]:
        with self._escritura, self._abrir() as c:
            c.execute("BEGIN IMMEDIATE")
            try:
                yield c
            except BaseException:
                c.execute("ROLLBACK")
                raise
            c.execute("COMMIT")

    # ------------------------------------------------------------ valores

    def leer_valor(self, clave: str) -> str | None:
        with self._abrir() as c:
            f = c.execute("SELECT valor FROM valores WHERE clave=?", (clave,)).fetchone()
        return f["valor"] if f else None

    def guardar_valor(self, clave: str, valor: str) -> None:
        with self._escribir() as c:
            c.execute("INSERT INTO valores VALUES (?,?) ON CONFLICT(clave) DO UPDATE SET valor=excluded.valor", (clave, valor))

    # ------------------------------------------------------------ ingreso

    def ingresar(self, alertas: list[Alerta], ventana_minutos: int, automatico: bool = False) -> dict[str, int]:
        """Guarda las alertas nuevas y las agrupa en casos. Las repetidas se ignoran."""
        nuevas, casos = 0, set()
        margen = timedelta(minutes=ventana_minutos)
        with self._escribir() as c:
            for a in sorted(alertas, key=lambda x: x.momento):
                if c.execute("SELECT 1 FROM alertas WHERE id=?", (a.id,)).fetchone():
                    continue
                momento = leer_fecha(a.momento) or ahora()
                fila = c.execute(
                    "SELECT id, severidad, primera, ultima FROM casos WHERE clave=? AND estado<>'validado' "
                    "AND primera<=? AND ultima>=? ORDER BY ultima DESC LIMIT 1",
                    (a.clave, iso(momento + margen), iso(momento - margen))).fetchone()
                if fila:
                    caso_id = fila["id"]
                    c.execute("UPDATE casos SET cantidad=cantidad+1, severidad=?, primera=?, ultima=? WHERE id=?",
                              (peor_severidad(fila["severidad"], a.severidad), min(fila["primera"], a.momento),
                               max(fila["ultima"], a.momento), caso_id))
                else:
                    caso_id = c.execute(
                        "INSERT INTO casos (clave, origen, titulo, regla_id, equipo, ip_origen, severidad, primera, ultima,"
                        " cantidad, estado, creado) VALUES (?,?,?,?,?,?,?,?,?,1,?,?)",
                        (a.clave, a.origen, a.titulo, a.regla_id, a.equipo, a.ip_origen, a.severidad, a.momento, a.momento,
                         "en_cola" if automatico else "nuevo", iso(ahora()))).lastrowid
                    casos.add(caso_id)
                c.execute("INSERT INTO alertas VALUES (?,?,?,?)",
                          (a.id, caso_id, a.momento, json.dumps(a.a_dict(), ensure_ascii=False)))
                nuevas += 1
        return {"alertas": nuevas, "casos": len(casos)}

    # ------------------------------------------------------------ lectura

    def caso(self, caso_id: int) -> dict[str, Any] | None:
        with self._abrir() as c:
            f = c.execute("SELECT * FROM casos WHERE id=?", (caso_id,)).fetchone()
        return dict(f) if f else None

    def alertas(self, caso_id: int, limite: int = 2000) -> list[Alerta]:
        """Las más viejas y las más nuevas si el caso supera el límite."""
        with self._abrir() as c:
            total = c.execute("SELECT COUNT(*) FROM alertas WHERE caso_id=?", (caso_id,)).fetchone()[0]
            if total <= limite:
                filas = c.execute("SELECT datos FROM alertas WHERE caso_id=? ORDER BY momento, id", (caso_id,)).fetchall()
            else:
                mitad = limite // 2
                a = c.execute("SELECT datos FROM alertas WHERE caso_id=? ORDER BY momento, id LIMIT ?", (caso_id, mitad)).fetchall()
                b = c.execute("SELECT datos FROM alertas WHERE caso_id=? ORDER BY momento DESC, id DESC LIMIT ?", (caso_id, mitad)).fetchall()
                filas = a + b[::-1]
        return [_alerta(f["datos"]) for f in filas]

    def analisis(self, caso_id: int) -> dict[str, Any] | None:
        """El análisis más reciente del caso."""
        return self._un_analisis("caso_id=? ORDER BY id DESC LIMIT 1", caso_id)

    def analisis_por_id(self, analisis_id: int | None) -> dict[str, Any] | None:
        return None if analisis_id is None else self._un_analisis("id=?", analisis_id)

    def _un_analisis(self, condicion: str, valor: int) -> dict[str, Any] | None:
        with self._abrir() as c:
            f = c.execute(f"SELECT * FROM analisis WHERE {condicion}", (valor,)).fetchone()
        if not f:
            return None
        d = dict(f)
        for k in ("resultado", "avisos", "enviado"):
            d[k] = json.loads(d[k])
        return d

    def previa(self, caso_id: int) -> dict[str, Any] | None:
        with self._abrir() as c:
            f = c.execute("SELECT * FROM previas WHERE caso_id=?", (caso_id,)).fetchone()
        return dict(f) if f else None

    def validaciones(self, caso_id: int) -> list[dict[str, Any]]:
        with self._abrir() as c:
            return [dict(f) for f in c.execute("SELECT * FROM validaciones WHERE caso_id=? ORDER BY id DESC", (caso_id,))]

    def relacionados(self, caso: dict[str, Any], horas: int = 24, limite: int = 10) -> list[dict[str, Any]]:
        """Otros casos del mismo equipo o de la misma IP cercanos en el tiempo."""
        desde = iso(leer_fecha(caso["primera"]) - timedelta(hours=horas))
        hasta = iso(leer_fecha(caso["ultima"]) + timedelta(hours=horas))
        with self._abrir() as c:
            filas = c.execute(
                "SELECT id, titulo, severidad, equipo, ip_origen, cantidad, primera, ultima FROM casos WHERE id<>? "
                "AND ((equipo<>'' AND equipo=?) OR (ip_origen<>'' AND ip_origen=?)) AND ultima>=? AND primera<=? "
                "ORDER BY ultima DESC LIMIT ?",
                (caso["id"], caso["equipo"], caso["ip_origen"], desde, hasta, limite)).fetchall()
        return [dict(f) for f in filas]

    def listar(self, vista: str = "pendientes", texto: str = "", pagina: int = 1, por_pagina: int = 50,
               sin_ia: bool = False) -> tuple[list[dict[str, Any]], int]:
        filtros, valores = [], []
        if vista == "pendientes":
            filtros.append("k.estado<>'validado'")
        elif vista == "validados":
            filtros.append("k.estado='validado'")
        if texto:
            patron = "%" + texto.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            filtros.append("(k.titulo LIKE ? ESCAPE '\\' OR k.equipo LIKE ? ESCAPE '\\' OR k.ip_origen LIKE ? ESCAPE '\\' OR k.regla_id LIKE ? ESCAPE '\\')")
            valores += [patron] * 4
        # En entrenamiento el orden no debe revelar la prioridad que sugirió la IA.
        ia = "NULL" if sin_ia else "json_extract(n.resultado,'$.prioridad')"
        donde = " WHERE " + " AND ".join(filtros) if filtros else ""
        orden = " ".join(f"WHEN '{s}' THEN {i}" for i, s in enumerate(reversed(SEVERIDADES)))
        with self._abrir() as c:
            total = c.execute(f"SELECT COUNT(*) FROM casos k{donde}", valores).fetchone()[0]
            filas = c.execute(
                f"SELECT k.*, n.resultado, n.alertas_cubiertas, n.avisos, v.prioridad AS prioridad_final, "
                f"v.veredicto AS veredicto_final, (p.caso_id IS NOT NULL) AS con_previa, "
                f"COALESCE(v.prioridad, {ia}, k.severidad) AS orden "
                f"FROM casos k "
                f"LEFT JOIN analisis n ON n.id=(SELECT MAX(id) FROM analisis WHERE caso_id=k.id) "
                f"LEFT JOIN validaciones v ON v.id=(SELECT MAX(id) FROM validaciones WHERE caso_id=k.id AND vigente=1) "
                f"LEFT JOIN previas p ON p.caso_id=k.id{donde} "
                f"ORDER BY {'k.ultima DESC' if vista == 'validados' else f'CASE orden {orden} ELSE 9 END, k.ultima DESC'}, k.id DESC "
                f"LIMIT ? OFFSET ?", (*valores, por_pagina, (pagina - 1) * por_pagina)).fetchall()
        salida = []
        for f in filas:
            d = dict(f)
            d["resultado"] = json.loads(d["resultado"]) if d["resultado"] else None
            d["avisos"] = json.loads(d["avisos"]) if d["avisos"] else []
            salida.append(d)
        return salida, total

    def contar(self) -> dict[str, int]:
        with self._abrir() as c:
            return {f["estado"]: f["n"] for f in c.execute("SELECT estado, COUNT(*) n FROM casos GROUP BY estado")}

    # ------------------------------------------------------------ análisis

    def encolar(self, caso_id: int) -> None:
        with self._escribir() as c:
            n = c.execute("UPDATE casos SET estado='en_cola', error='', reintentar_desde='', intentos=0 "
                          "WHERE id=? AND estado IN ('nuevo','analizado','error')", (caso_id,)).rowcount
        if not n:
            raise Conflicto("Este caso ya está en análisis o fue validado.")

    def encolar_nuevos(self) -> int:
        with self._escribir() as c:
            return c.execute("UPDATE casos SET estado='en_cola', error='', reintentar_desde='', intentos=0 WHERE estado='nuevo'").rowcount

    def recuperar_interrumpidos(self) -> None:
        with self._escribir() as c:
            c.execute("UPDATE casos SET estado='en_cola' WHERE estado='analizando'")

    def tomar(self) -> dict[str, Any] | None:
        """Toma el caso más grave de la cola."""
        orden = " ".join(f"WHEN '{s}' THEN {i}" for i, s in enumerate(reversed(SEVERIDADES)))
        with self._escribir() as c:
            f = c.execute(f"SELECT * FROM casos WHERE estado='en_cola' AND reintentar_desde<=? "
                          f"ORDER BY CASE severidad {orden} END, id LIMIT 1", (iso(ahora()),)).fetchone()
            if f:
                c.execute("UPDATE casos SET estado='analizando' WHERE id=?", (f["id"],))
        return dict(f) if f else None

    def pedidos_ultima_hora(self) -> int:
        limite = iso(ahora() - timedelta(hours=1))
        with self._abrir() as c:
            return c.execute("SELECT COUNT(*) FROM valores WHERE clave LIKE 'pedido:%' AND valor>=?", (limite,)).fetchone()[0]

    def anotar_pedido(self) -> None:
        """Cuenta cada pedido a la IA, también los que fallan, para respetar el tope por hora."""
        limite = iso(ahora() - timedelta(hours=1))
        with self._escribir() as c:
            c.execute("DELETE FROM valores WHERE clave LIKE 'pedido:%' AND valor<?", (limite,))
            c.execute("INSERT INTO valores VALUES ('pedido:' || lower(hex(randomblob(12))), ?)", (iso(ahora()),))

    def guardar_analisis(self, caso_id: int, a, alertas_cubiertas: int) -> int:
        with self._escribir() as c:
            n = c.execute(
                "INSERT INTO analisis (caso_id, creado, motor, modelo, resultado, avisos, enviado, tokens_entrada,"
                " tokens_salida, costo, segundos, alertas_cubiertas) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (caso_id, iso(ahora()), a.motor, a.modelo, json.dumps(a.resultado, ensure_ascii=False),
                 json.dumps(a.avisos, ensure_ascii=False), json.dumps(a.enviado, ensure_ascii=False),
                 a.tokens_entrada, a.tokens_salida, a.costo, a.segundos, alertas_cubiertas)).lastrowid
            c.execute("UPDATE casos SET estado='analizado', error='', intentos=0 WHERE id=? AND estado='analizando'", (caso_id,))
        return n

    def fallar(self, caso_id: int, mensaje: str, reintentar_en: int | None) -> None:
        with self._escribir() as c:
            if reintentar_en is None:
                c.execute("UPDATE casos SET estado='error', error=? WHERE id=? AND estado='analizando'", (mensaje, caso_id))
            else:
                c.execute("UPDATE casos SET estado='en_cola', error=?, intentos=intentos+1, reintentar_desde=? "
                          "WHERE id=? AND estado='analizando'",
                          (mensaje, iso(ahora() + timedelta(seconds=reintentar_en)), caso_id))

    # ------------------------------------------------------------ analista

    def guardar_previa(self, caso_id: int, analista: str, veredicto: str, prioridad: str) -> None:
        with self._escribir() as c:
            if c.execute("SELECT 1 FROM previas WHERE caso_id=?", (caso_id,)).fetchone():
                raise Conflicto("Ya registraste tu clasificación inicial para este caso.")
            c.execute("INSERT INTO previas VALUES (?,?,?,?,?)", (caso_id, analista, veredicto, prioridad, iso(ahora())))

    def validar(self, caso_id: int, analisis_id: int | None, analista: str, veredicto: str, prioridad: str, comentario: str, cuerpo: str) -> None:
        with self._escribir() as c:
            actual = c.execute("SELECT estado, (SELECT MAX(id) FROM analisis WHERE caso_id=casos.id) ultimo FROM casos WHERE id=?", (caso_id,)).fetchone()
            if not actual or actual["estado"] not in ("nuevo", "analizado", "error"):
                raise Conflicto("Este caso está en análisis o ya fue validado. Recargá la página.")
            if actual["ultimo"] != analisis_id:
                raise Conflicto("Hay un análisis más nuevo que el que estabas viendo. Revisalo antes de validar.")
            c.execute("UPDATE validaciones SET vigente=0 WHERE caso_id=?", (caso_id,))
            c.execute("INSERT INTO validaciones (caso_id, analisis_id, analista, veredicto, prioridad, comentario, cuerpo, creado)"
                      " VALUES (?,?,?,?,?,?,?,?)",
                      (caso_id, analisis_id, analista, veredicto, prioridad, comentario, cuerpo, iso(ahora())))
            c.execute("UPDATE casos SET estado='validado', error='' WHERE id=?", (caso_id,))

    def reabrir(self, caso_id: int) -> None:
        with self._escribir() as c:
            con_analisis = c.execute("SELECT 1 FROM analisis WHERE caso_id=?", (caso_id,)).fetchone()
            n = c.execute("UPDATE casos SET estado=? WHERE id=? AND estado='validado'",
                          ("analizado" if con_analisis else "nuevo", caso_id)).rowcount
            if not n:
                raise Conflicto("Solo se puede reabrir un caso validado.")
            c.execute("UPDATE validaciones SET vigente=0 WHERE caso_id=?", (caso_id,))

    # ------------------------------------------------------------ ejemplos

    _SOLO_EJEMPLOS = ("SELECT id FROM casos WHERE estado<>'analizando' AND id IN (SELECT caso_id FROM alertas WHERE id LIKE 'ej-%') "
                      "AND id NOT IN (SELECT caso_id FROM alertas WHERE id NOT LIKE 'ej-%')")

    def contar_ejemplos(self) -> int:
        with self._abrir() as c:
            return c.execute(f"SELECT COUNT(*) FROM ({self._SOLO_EJEMPLOS})").fetchone()[0]

    def borrar_ejemplos(self) -> int:
        """Borra los casos formados solo por alertas de ejemplo, con sus análisis y validaciones."""
        with self._escribir() as c:
            ids = [f["id"] for f in c.execute(self._SOLO_EJEMPLOS)]
            for i in ids:
                for tabla in ("validaciones", "previas", "analisis", "alertas"):
                    c.execute(f"DELETE FROM {tabla} WHERE caso_id=?", (i,))
                c.execute("DELETE FROM casos WHERE id=?", (i,))
        return len(ids)

    # ------------------------------------------------------------ métricas

    def metricas(self) -> dict[str, Any]:
        with self._abrir() as c:
            pares = [dict(f) for f in c.execute(
                "SELECT v.caso_id, k.titulo, v.veredicto, v.prioridad, v.creado, v.analista, n.creado AS analizado, "
                "json_extract(n.resultado,'$.veredicto') ia_veredicto, json_extract(n.resultado,'$.prioridad') ia_prioridad, "
                "p.veredicto previa_veredicto, p.prioridad previa_prioridad "
                "FROM validaciones v JOIN casos k ON k.id=v.caso_id LEFT JOIN previas p ON p.caso_id=v.caso_id "
                "JOIN analisis n ON n.id=v.analisis_id WHERE v.vigente=1 AND n.motor='claude' ORDER BY v.id DESC")]
            uso = dict(c.execute("SELECT COUNT(*) pedidos, COALESCE(SUM(tokens_entrada),0) entrada, COALESCE(SUM(tokens_salida),0) salida, "
                                 "COALESCE(SUM(costo),0) costo, SUM(costo IS NULL) sin_precio FROM analisis WHERE motor='claude'").fetchone())
            alertas = c.execute("SELECT COUNT(*) FROM alertas").fetchone()[0]
            casos = c.execute("SELECT COUNT(*) FROM casos").fetchone()[0]
            validados = c.execute("SELECT COUNT(*) FROM casos WHERE estado='validado'").fetchone()[0]
        return {"pares": pares, "uso": uso, "alertas": alertas, "casos": casos, "validados": validados}
