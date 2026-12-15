"""Limpia los datos antes de enviarlos a Claude y restaura los nombres reales al volver."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Iterable

from .normalizar import Alerta, aplanar

# Los secretos se eliminan siempre. No se restauran.
_SECRETOS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S), "[CLAVE_PRIVADA]"),
    (re.compile(r"\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*"), "[TOKEN]"),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "[CLAVE_AWS]"),
    (re.compile(r"\b(?:sk-[\w-]{16,}|gh[pousr]_\w{20,}|github_pat_\w{20,}|xox[abprs]-[\w-]{10,})"), "[TOKEN]"),
    (re.compile(r"(?i)(\bauthorization\s*[:=]\s*[\"']?(?:basic|bearer|digest|negotiate)\s+)[^\s\"',]+"), r"\1[SECRETO]"),
    (re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://[^\s:/@]+:)[^\s@/]+(?=@)"), r"\1[SECRETO]"),
    (re.compile(
        r"(?i)((?<![a-z0-9])[\w-]*(?:password|passwd|pwd(?![\"']?\s*[=:]\s*[\"']?[/~])|contrase(?:ñ|n)a|secret|api[_-]?key|access[_-]?token|client[_-]?secret)"
        r"[\"']?\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s&,;\"']+)"), r"\1[SECRETO]"),
    (re.compile(r"(?i)((?:^|\s)--?(?:password|passwd|pwd|token|secret)\s+)(\"[^\"]*\"|'[^']*'|[^\s\"']+)"), r"\1[SECRETO]"),
]
_CAMPO_SECRETO = re.compile(r"(?i)^(?:.*[_.-])?(?:password|passwd|pwd|secret|api[_-]?key|token|authorization|cookie)$")
_CORREO = re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
_MARCA = re.compile(r"\b(?:USUARIO|EQUIPO|CORREO|IP_INTERNA)_\d+\b")

# Estas cuentas se conservan porque su nombre cambia el análisis.
_CUENTAS_COMUNES = {
    "root", "admin", "administrator", "administrador", "system", "guest", "invitado", "anonymous", "nobody",
    "daemon", "www-data", "apache", "nginx", "mysql", "postgres", "oracle", "test", "user", "ubuntu", "ec2-user",
    "local service", "network service", "anonymous logon", "nt authority\\system", "unknown", "none", "null",
}
_REDES_INTERNAS = [ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
_CAMPOS_USUARIO = re.compile(
    r"(?i)(?:^|\.)(?:srcuser|dstuser|user\.name|username|(?:target|subject)UserName|related\.user|uname_after|user|usuario)$")
_CAMPOS_EQUIPO = re.compile(r"(?i)(?:^|\.)(?:agent\.name|hostname|host\.name|computer|workstationName|equipo)$")


def quitar_secretos(texto: str) -> str:
    for patron, reemplazo in _SECRETOS:
        texto = patron.sub(reemplazo, texto)
    return texto


def _recorrer(dato: Any, funcion, clave: str = "") -> Any:
    if isinstance(dato, dict):
        return {k: _recorrer(v, funcion, str(k)) for k, v in dato.items()}
    if isinstance(dato, list):
        return [_recorrer(v, funcion, clave) for v in dato]
    if isinstance(dato, str):
        return funcion(dato, clave)
    return dato


def ip_interna(texto: str) -> bool:
    try:
        ip = ipaddress.ip_address(texto)
    except ValueError:
        return False
    return ip.version == 4 and any(ip in red for red in _REDES_INTERNAS)


class Filtro:
    """Reemplaza datos identificables por marcas estables dentro de un análisis."""

    def __init__(self, seudonimizar: bool, alertas: Iterable[Alerta] = (), equipos: Iterable[str] = ()):
        self.seudonimizar = seudonimizar
        self._ida: dict[str, str] = {}
        self._vuelta: dict[str, str] = {}
        self._cuenta: dict[str, int] = {}
        self._patron: re.Pattern[str] | None = None
        if seudonimizar:
            self._registrar(alertas, equipos)

    def _marca(self, tipo: str, valor: str) -> str:
        clave = valor.lower()
        if clave not in self._ida:
            self._cuenta[tipo] = self._cuenta.get(tipo, 0) + 1
            marca = f"{tipo}_{self._cuenta[tipo]}"
            self._ida[clave] = marca
            self._vuelta[marca] = valor
        return self._ida[clave]

    def _registrar(self, alertas: Iterable[Alerta], equipos: Iterable[str]) -> None:
        nombres: dict[str, str] = {}
        grupos: list[list[tuple[str, str]]] = []
        for a in alertas:
            candidatos = [("EQUIPO", a.equipo), ("USUARIO", a.usuario)]
            for campo, valor in aplanar(a.cruda).items():
                if isinstance(valor, str) and valor:
                    limpio = re.sub(r"\.\d+(?=\.|$)", "", campo)
                    if _CAMPOS_EQUIPO.search(limpio):
                        candidatos.append(("EQUIPO", valor))
                    elif _CAMPOS_USUARIO.search(limpio):
                        candidatos.extend(("USUARIO", v.strip()) for v in valor.split(","))
            grupos.append(candidatos)
        grupos.append([("EQUIPO", e) for e in equipos])
        for candidatos in grupos:
            for tipo, valor in candidatos:
                if tipo == "USUARIO" and "\\" in valor:
                    if valor.lower() in _CUENTAS_COMUNES:
                        continue
                    valor = valor.rsplit("\\", 1)[1]
                valor = valor.strip()
                if len(valor) < 3 or valor.isdigit() or "@" in valor or valor.lower() in _CUENTAS_COMUNES:
                    continue
                if _IPV4.fullmatch(valor) or valor.lower() in nombres:
                    continue
                nombres[valor.lower()] = valor
                self._marca(tipo, valor)
        if nombres:
            orden = sorted(nombres.values(), key=len, reverse=True)
            self._patron = re.compile(
                r"(?<![\w-])(?:" + "|".join(re.escape(n) for n in orden) + r")(?![\w-])", re.I)

    def texto(self, texto: str, clave: str = "") -> str:
        if clave and _CAMPO_SECRETO.match(clave) and not texto.startswith(("/", "~")):
            return "[SECRETO]"
        texto = quitar_secretos(texto)
        if not self.seudonimizar:
            return texto
        texto = _CORREO.sub(lambda m: self._marca("CORREO", m.group()), texto)
        texto = _IPV4.sub(
            lambda m: self._marca("IP_INTERNA", m.group()) if ip_interna(m.group()) else m.group(), texto)
        if self._patron:
            texto = self._patron.sub(lambda m: self._ida[m.group().lower()], texto)
        return texto

    def aplicar(self, dato: Any) -> Any:
        return _recorrer(dato, self.texto)

    def restaurar(self, dato: Any) -> Any:
        return _recorrer(dato, lambda t, _: _MARCA.sub(lambda m: self._vuelta.get(m.group(), m.group()), t))
