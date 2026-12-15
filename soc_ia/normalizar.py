"""Convierte alertas de Wazuh 4, hallazgos de Wazuh 5 y registros sueltos a un formato único."""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable

from .config import SEVERIDADES

NIVELES_V5 = {"informational": "informativa", "low": "baja", "medium": "media", "high": "alta", "critical": "critica"}
NIVEL_MINIMO_V4 = {"informativa": 0, "baja": 3, "media": 7, "alta": 12, "critica": 15}
MAX_ALERTAS_IMPORTADAS = 5000


class FormatoInvalido(Exception):
    """El contenido importado no se pudo interpretar."""


@dataclass
class Alerta:
    id: str
    origen: str            # wazuh4, wazuh5 o manual
    momento: str           # ISO 8601 en UTC
    severidad: str
    nivel: str             # valor original de Wazuh
    regla_id: str
    titulo: str
    equipo: str = ""
    equipo_ip: str = ""
    ip_origen: str = ""
    ip_destino: str = ""
    usuario: str = ""
    registro: str = ""
    mitre: list[str] = field(default_factory=list)
    cruda: dict[str, Any] = field(default_factory=dict)

    @property
    def clave(self) -> str:
        """Alertas con la misma clave pueden formar parte del mismo caso."""
        partes = (self.origen, self.regla_id, self.titulo if self.origen == "manual" else "",
                  self.equipo, self.ip_origen)
        return hashlib.sha256(json.dumps(partes, ensure_ascii=False).encode()).hexdigest()[:32]

    def a_dict(self) -> dict[str, Any]:
        return asdict(self)


_MESES = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
_TECNICA = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")

# ------------------------------------------------------------------ utilidades

def ahora() -> datetime:
    return datetime.now(timezone.utc)


def iso(momento: datetime) -> str:
    return momento.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def leer_fecha(valor: Any) -> datetime | None:
    """Acepta las variantes de fecha de Wazuh, incluidos +0000 y los nanosegundos."""
    if isinstance(valor, bool) or valor is None:
        return None
    try:
        if isinstance(valor, (int, float)) or re.fullmatch(r"\d{10}(\d{3})?", str(valor).strip()):
            n = float(valor)
            return datetime.fromtimestamp(n / 1000 if n > 1e11 else n, timezone.utc)
        texto = str(valor).strip()
        m = re.fullmatch(r"([A-Z][a-z]{2}) (\d{1,2}), (\d{4}) @ (\d\d):(\d\d):(\d\d)(?:\.(\d{1,6}))?", texto)
        if m and m.group(1) in _MESES:  # CSV exportado desde el panel, en hora local
            return datetime(int(m.group(3)), _MESES.index(m.group(1)) + 1, int(m.group(2)), int(m.group(4)),
                            int(m.group(5)), int(m.group(6)), int((m.group(7) or "0").ljust(6, "0"))
                            ).astimezone(timezone.utc)
        m = re.fullmatch(
            r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:[.,](\d+))?\s*(Z|[+-]\d\d:?\d\d)?", texto)
        if not m:
            return None
        fecha, hora, fraccion, zona = m.groups()
        zona = "+00:00" if zona in (None, "Z") else (zona if ":" in zona else zona[:3] + ":" + zona[3:])
        return datetime.fromisoformat(f"{fecha}T{hora}.{(fraccion or '0')[:6].ljust(6, '0')}{zona}").astimezone(timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def buscar(d: Any, *rutas: str) -> str:
    """Devuelve el primer valor no vacío entre varias rutas con puntos."""
    for ruta in rutas:
        actual = d
        for parte in ruta.split("."):
            if isinstance(actual, list):
                actual = actual[0] if actual else None
            actual = actual.get(parte) if isinstance(actual, dict) else None
            if actual is None:
                break
        if isinstance(actual, list):
            actual = actual[0] if actual else None
        if actual is not None and not isinstance(actual, (dict, list)) and str(actual).strip() not in ("", "-"):
            return str(actual).strip()
    return ""


def _lista(d: Any, ruta: str) -> list[str]:
    actual = d
    for parte in ruta.split("."):
        actual = actual.get(parte) if isinstance(actual, dict) else None
    if actual is None:
        return []
    return [str(x) for x in (actual if isinstance(actual, list) else [actual])]


def _ip(texto: str) -> str:
    texto = texto.removeprefix("::ffff:")
    try:
        ip = ipaddress.ip_address(texto)
    except ValueError:
        return ""
    return "" if ip.is_unspecified else str(ip)


def _hash(*partes: Any) -> str:
    return hashlib.sha256(json.dumps(partes, sort_keys=True, ensure_ascii=False, default=str).encode()).hexdigest()[:24]


# ---------------------------------------------------------------- Wazuh 4 y 5

def severidad_v4(nivel: int) -> str:
    resultado = "informativa"
    for nombre, minimo in NIVEL_MINIMO_V4.items():
        if nivel >= minimo:
            resultado = nombre
    return resultado


def _desde_v4(d: dict[str, Any]) -> Alerta:
    try:
        nivel = int(float(buscar(d, "rule.level") or 0))
    except (ValueError, OverflowError):
        nivel = 0
    fecha = leer_fecha(d.get("timestamp")) or leer_fecha(d.get("@timestamp"))
    evento = "data.win.eventdata."
    return Alerta(
        id="w4-" + _hash(buscar(d, "manager.name"), buscar(d, "id"), iso(fecha) if fecha else "",
                         buscar(d, "rule.id"), buscar(d, "agent.id"), "" if buscar(d, "id") else d),
        origen="wazuh4",
        momento=iso(fecha or ahora()),
        severidad=severidad_v4(nivel),
        nivel=str(nivel),
        regla_id=buscar(d, "rule.id"),
        titulo=buscar(d, "rule.description") or f"Regla {buscar(d, 'rule.id')}",
        equipo=buscar(d, "agent.name", "predecoder.hostname"),
        equipo_ip=_ip(buscar(d, "agent.ip")),
        ip_origen=_ip(buscar(d, "data.srcip", "data.src_ip", evento + "ipAddress", evento + "sourceIp",
                             "data.aws.sourceIPAddress", "data.aws.source_ip_address", "data.office365.ClientIP")),
        ip_destino=_ip(buscar(d, "data.dstip", "data.dest_ip", evento + "destinationIp")),
        usuario=buscar(d, "data.dstuser", "data.srcuser", evento + "targetUserName", evento + "user",
                       evento + "subjectUserName", "syscheck.uname_after", "data.office365.UserId"),
        registro=buscar(d, "full_log", "data.win.system.message"),
        mitre=_TECNICA.findall(" ".join(_lista(d, "rule.mitre.id"))),
        cruda=d,
    )


def _desde_v5(d: dict[str, Any]) -> Alerta:
    nivel = buscar(d, "wazuh.rule.level").lower()
    fecha = leer_fecha(d.get("@timestamp"))
    regla = buscar(d, "wazuh.rule.id")
    evento = buscar(d, "event.doc_id")
    mitre = _lista(d, "wazuh.rule.mitre.subtechnique.id") + _lista(d, "wazuh.rule.mitre.technique.id")
    if not mitre:
        mitre = [t.split(".", 1)[1].upper() for t in _lista(d, "wazuh.rule.tags")
                 if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t.lower())]
    return Alerta(
        id="w5-" + _hash(evento, regla, "" if evento else d),
        origen="wazuh5",
        momento=iso(fecha or ahora()),
        severidad=NIVELES_V5.get(nivel, "informativa"),
        nivel=nivel or "sin nivel",
        regla_id=regla,
        titulo=buscar(d, "wazuh.rule.title") or f"Regla {regla}",
        equipo=buscar(d, "wazuh.agent.name", "wazuh.agent.host.hostname", "host.name", "host.hostname"),
        equipo_ip=_ip(buscar(d, "wazuh.agent.host.ip", "host.ip")),
        ip_origen=_ip(buscar(d, "source.ip", "client.ip")),
        ip_destino=_ip(buscar(d, "destination.ip", "server.ip")),
        usuario=buscar(d, "user.name", "user.target.name", "source.user.name", "destination.user.name"),
        registro=buscar(d, "event.original", "message", "process.command_line"),
        mitre=list(dict.fromkeys(mitre)),
        cruda=d,
    )


# ---------------------------------------------------------- registros manuales

_IP_TEXTO = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\d)")
_SEVERIDAD_TEXTO = {
    "critical": "critica", "critica": "critica", "crítica": "critica", "high": "alta", "alta": "alta",
    "medium": "media", "media": "media", "low": "baja", "baja": "baja",
    "informational": "informativa", "info": "informativa", "informativa": "informativa",
}


def _primero(d: dict[str, Any], *nombres: str) -> str:
    planos = {re.sub(r"[\s_.-]", "", k.lower()): v for k, v in aplanar(d).items()}
    for n in nombres:
        v = planos.get(n)
        if v not in (None, "", "-"):
            return str(v).strip()
    return ""


def _desde_generico(d: dict[str, Any]) -> Alerta:
    fecha = leer_fecha(_primero(d, "timestamp", "time", "datetime", "date", "fecha", "eventtime"))
    severidad = _SEVERIDAD_TEXTO.get(_primero(d, "severity", "severidad", "priority", "prioridad", "level").lower(), "media")
    registro = _primero(d, "fulllog", "log", "message", "raw", "registro", "description", "descripcion")
    origen = _ip(_primero(d, "srcip", "sourceip", "ipaddress", "clientip", "iporigen"))
    if not origen:
        origen = next((i for i in map(_ip, _IP_TEXTO.findall(registro)) if i), "")
    titulo = _primero(d, "alertrule", "rulename", "title", "titulo", "name", "alert", "signature", "description")
    return Alerta(
        id="mn-" + _hash(d),
        origen="manual",
        momento=iso(fecha or ahora()),
        severidad=severidad,
        nivel="manual",
        regla_id=_primero(d, "ruleid", "alertid", "id"),
        titulo=(titulo or registro.splitlines()[0] if (titulo or registro) else "Registro importado")[:160],
        equipo=_primero(d, "hostname", "host", "agentname", "computer", "equipo"),
        ip_origen=origen,
        ip_destino=_ip(_primero(d, "dstip", "destip", "destinationip", "ipdestino")),
        usuario=_primero(d, "username", "user", "usuario", "account", "targetusername"),
        registro=registro or json.dumps(d, ensure_ascii=False),
        cruda=d,
    )


def aplanar(d: Any, prefijo: str = "") -> dict[str, Any]:
    """{'a': {'b': 1}} se convierte en {'a.b': 1}."""
    salida: dict[str, Any] = {}
    if isinstance(d, dict):
        for k, v in d.items():
            salida.update(aplanar(v, f"{prefijo}.{k}" if prefijo else str(k)))
    elif isinstance(d, list) and any(isinstance(x, (dict, list)) for x in d):
        for i, v in enumerate(d):
            salida.update(aplanar(v, f"{prefijo}.{i}"))
    elif isinstance(d, list):
        salida[prefijo] = ", ".join(str(x) for x in d)
    else:
        salida[prefijo] = d
    return salida


def _anidar(plano: dict[str, Any]) -> dict[str, Any]:
    """Reconstruye la estructura de un CSV exportado desde el panel de Wazuh."""
    salida: dict[str, Any] = {}
    for clave, valor in plano.items():
        if clave is None or valor in (None, "", "-"):
            continue
        partes = str(clave).removeprefix("_source.").split(".")
        nodo = salida
        for p in partes[:-1]:
            siguiente = nodo.get(p)
            if not isinstance(siguiente, dict):
                siguiente = nodo[p] = {}
            nodo = siguiente
        nodo[partes[-1]] = valor
    return salida


def normalizar(d: dict[str, Any]) -> Alerta:
    """Reconoce el formato y devuelve una alerta."""
    if isinstance(d.get("_source"), dict):
        d = d["_source"]
    if any("." in str(k) for k in d):
        d = _anidar(d)
    if isinstance(d.get("wazuh"), dict) and isinstance(d["wazuh"].get("rule"), dict):
        return _desde_v5(d)
    if isinstance(d.get("rule"), dict) and ("level" in d["rule"] or "description" in d["rule"]):
        return _desde_v4(d)
    return _desde_generico(d)


def _desarmar(dato: Any) -> Iterable[dict[str, Any]]:
    if isinstance(dato, dict):
        hits = dato.get("hits")
        if isinstance(hits, dict) and isinstance(hits.get("hits"), list):
            yield from _desarmar(hits["hits"])
        elif isinstance(dato.get("data"), dict) and isinstance(dato["data"].get("affected_items"), list):
            yield from _desarmar(dato["data"]["affected_items"])
        elif dato:
            yield dato
    elif isinstance(dato, list):
        for x in dato:
            if not isinstance(x, dict):
                raise FormatoInvalido("La lista JSON debe contener objetos, uno por alerta.")
            yield from _desarmar(x)
    else:
        raise FormatoInvalido("El JSON debe ser un objeto o una lista de objetos.")


def _interpretar(contenido: str, nombre: str) -> list[dict[str, Any]]:
    texto = contenido.lstrip("\ufeff").strip()
    if not texto:
        raise FormatoInvalido("El contenido está vacío.")
    if texto[0] in "[{":
        try:
            return list(_desarmar(json.loads(texto)))
        except json.JSONDecodeError as error_json:
            lineas = [l for l in texto.splitlines() if l.strip()]
            filas: list[dict[str, Any]] = []
            for n, linea in enumerate(lineas, 1):
                try:
                    filas.extend(_desarmar(json.loads(linea)))
                except json.JSONDecodeError:
                    if n == 1:
                        break
                    raise FormatoInvalido(f"La línea {n} no es JSON válido.") from None
            if filas:
                return filas
            if texto[0] == "{" or nombre.lower().endswith((".json", ".jsonl")):
                raise FormatoInvalido(
                    f"El JSON tiene un error en la línea {error_json.lineno}, columna {error_json.colno}.") from None
    if nombre.lower().endswith(".csv"):
        csv.field_size_limit(10_000_000)
        try:
            return [x for x in (_anidar(f) for f in csv.DictReader(io.StringIO(texto))) if x]
        except csv.Error as e:
            raise FormatoInvalido(f"El CSV no se pudo leer: {e}") from None
    campos = {}
    for linea in texto.splitlines():
        m = re.match(r"\s*([A-Za-zÁÉÍÓÚáéíóúñÑ][\w .\-]{1,30}?)\s*[:=]\s+(\S.*)$", linea)
        if m:
            campos[m.group(1).strip()] = m.group(2).strip()
    conocidos = {"severity", "severidad", "rule", "alert rule", "source ip", "src_ip", "hostname", "host",
                 "user", "username", "timestamp", "time", "title", "description", "srcip", "regla", "equipo"}
    if len(campos) >= 2 and any(c.lower() in conocidos for c in campos):
        return [{**campos, "registro": texto}]
    return [{"registro": texto}]


def importar(contenido: str, nombre: str = "") -> list[Alerta]:
    """Lee JSON, JSONL, CSV o texto libre. Descarta repetidas dentro del mismo archivo."""
    filas = _interpretar(contenido, nombre)
    if not filas:
        raise FormatoInvalido("No se encontraron alertas en el contenido.")
    if len(filas) > MAX_ALERTAS_IMPORTADAS:
        raise FormatoInvalido(f"El archivo tiene {len(filas)} alertas. El máximo por importación es {MAX_ALERTAS_IMPORTADAS}.")
    return list({a.id: a for a in map(normalizar, filas)}.values())


def peor_severidad(a: str, b: str) -> str:
    return max(a, b, key=SEVERIDADES.index)
