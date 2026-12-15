"""Lectura de alertas desde el indexer de Wazuh, versiones 4 y 5."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Callable

import requests
import urllib3

from .config import SEVERIDADES, Config
from .normalizar import NIVEL_MINIMO_V4, NIVELES_V5, Alerta, ahora, iso, leer_fecha, normalizar

log = logging.getLogger(__name__)
PAGINA = 500
PAGINA_MAXIMA = 10000
# Wazuh puede indexar una alerta minutos después de su fecha: se relee este margen.
SOLAPAMIENTO = timedelta(minutes=15)


class ErrorWazuh(Exception):
    """No se pudo leer el indexer."""


@dataclass(frozen=True)
class Fuente:
    version: str
    indice: str
    fecha: str
    fecha_hit: str


FUENTES = {
    "4": Fuente("4", "wazuh-alerts-*", "timestamp", "timestamp"),
    "5": Fuente("5", "wazuh-findings-v5-*", "@timestamp", "@timestamp"),
}


class Indexer:
    def __init__(self, config: Config):
        self.config = config
        self.sesion = requests.Session()
        self.sesion.auth = (config.wazuh_usuario, config.wazuh_clave)
        self.sesion.trust_env = False  # el indexer es local: no usa proxy ni .netrc
        if not config.wazuh_verificar_tls:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            self.sesion.verify = False
        elif config.wazuh_ca:
            self.sesion.verify = config.wazuh_ca

    def _pedir(self, metodo: str, ruta: str, **kw: Any) -> dict[str, Any]:
        try:
            r = self.sesion.request(metodo, self.config.wazuh_url + ruta, timeout=(10, 60), allow_redirects=False, **kw)
        except requests.exceptions.SSLError as e:
            raise ErrorWazuh(
                "El certificado de Wazuh no es de confianza. Indicá WAZUH_CERTIFICADO_CA o, "
                "solo en un laboratorio local, usá WAZUH_VERIFICAR_TLS=no.") from e
        except requests.exceptions.ConnectionError as e:
            raise ErrorWazuh(f"No hay conexión con {self.config.wazuh_url}. Revisá que el indexer esté activo y el puerto publicado.") from e
        except requests.exceptions.RequestException as e:
            raise ErrorWazuh(f"Falló la consulta a Wazuh: {type(e).__name__}") from e
        if r.status_code == 401:
            raise ErrorWazuh("Wazuh rechazó el usuario o la clave.")
        if r.status_code == 403:
            raise ErrorWazuh("El usuario de Wazuh no tiene permiso para leer estas alertas.")
        if r.status_code != 200:
            raise ErrorWazuh(f"Wazuh respondió con el código {r.status_code}.")
        try:
            datos = r.json()
        except ValueError:
            datos = None
        if not isinstance(datos, dict):
            raise ErrorWazuh("La respuesta no es del indexer de Wazuh. Verificá que la dirección use el puerto 9200.")
        return datos

    def fuentes(self) -> list[Fuente]:
        v = self.config.wazuh_version
        return list(FUENTES.values()) if v == "auto" else [FUENTES[v]]

    def consulta(self, fuente: Fuente, desde: datetime, tamano: int) -> dict[str, Any]:
        minima = self.config.severidad_minima
        if fuente.version == "4":
            nivel: dict[str, Any] = {"range": {"rule.level": {"gte": NIVEL_MINIMO_V4[minima]}}}
        else:
            permitidas = SEVERIDADES[SEVERIDADES.index(minima):]
            nivel = {"terms": {"wazuh.rule.level": [k for k, v in NIVELES_V5.items() if v in permitidas]}}
        rango = {fuente.fecha: {"gte": int(desde.timestamp() * 1000), "format": "epoch_millis"}}
        return {
            "size": tamano,
            "track_total_hits": False,
            "sort": [{fuente.fecha: {"order": "asc", "unmapped_type": "date"}}],
            "query": {"bool": {"filter": [{"range": rango}, nivel]}},
        }

    def probar(self) -> str:
        datos = self._pedir("GET", "/")
        partes = []
        for f in self.fuentes():
            r = self._pedir("POST", f"/{f.indice}/_count", params={"ignore_unavailable": "true", "allow_no_indices": "true"})
            partes.append(f"Wazuh {f.version}: {r.get('count', 0)} alertas")
        return f"Conectado a {datos.get('cluster_name', 'Wazuh')}. " + ", ".join(partes) + "."

    def leer(self, fuente: Fuente, desde: datetime, guardar: Callable[[list[Alerta]], None]) -> datetime:
        """Entrega las alertas por página, de la más vieja a la más nueva. Devuelve la última fecha leída."""
        tamano, ultimo = PAGINA, desde
        while True:
            r = self._pedir("POST", f"/{fuente.indice}/_search", json=self.consulta(fuente, desde, tamano),
                            params={"ignore_unavailable": "true", "allow_no_indices": "true"})
            hits = r.get("hits", {}).get("hits", [])
            if r.get("timed_out") or r.get("_shards", {}).get("failed"):
                raise ErrorWazuh("El indexer devolvió resultados incompletos. Se reintentará en el próximo ciclo.")
            alertas = [normalizar(h) for h in hits if isinstance(h.get("_source"), dict)]
            if alertas:
                guardar(alertas)
            fechas = [f for h in hits if (f := leer_fecha((h.get("_source") or {}).get(fuente.fecha_hit)))]
            if fechas:
                ultimo = max(ultimo, max(fechas))
            if len(hits) < tamano:
                return ultimo
            # El filtro trabaja en milisegundos: si la página completa cae en el mismo, se agranda.
            if int(ultimo.timestamp() * 1000) > int(desde.timestamp() * 1000):
                desde, tamano = ultimo, PAGINA
            elif tamano < PAGINA_MAXIMA:
                tamano = min(tamano * 4, PAGINA_MAXIMA)
            else:
                log.warning("Más de %s alertas en el mismo milisegundo: se omite el resto.", PAGINA_MAXIMA)
                desde, tamano = desde + timedelta(milliseconds=1), PAGINA


def sincronizar(config: Config, base) -> dict[str, int]:
    """Lee lo nuevo de cada fuente y lo guarda. Devuelve cuántas alertas y casos se agregaron."""
    indexer = Indexer(config)
    total = {"alertas": 0, "casos": 0}
    errores: list[str] = []

    def guardar(alertas: list[Alerta]) -> None:
        r = base.ingresar(alertas, config.ventana_minutos, automatico=config.automatico)
        total["alertas"] += r["alertas"]
        total["casos"] += r["casos"]

    fuentes = indexer.fuentes()
    for fuente in fuentes:
        # Cambiar la severidad o las horas iniciales vuelve a leer: lo ya guardado no se duplica.
        clave = f"cursor:{config.wazuh_url}:{fuente.indice}:{config.severidad_minima}:{config.horas_iniciales}"
        previo = leer_fecha(base.leer_valor(clave))
        desde = previo - SOLAPAMIENTO if previo else ahora() - timedelta(hours=config.horas_iniciales)
        try:
            ultimo = indexer.leer(fuente, desde, guardar)
        except ErrorWazuh as e:
            errores.append(str(e))
            continue
        # Una fecha futura por un reloj mal configurado no debe adelantar el cursor.
        base.guardar_valor(clave, iso(max(previo or desde, min(ultimo, ahora()))))
    if len(errores) == len(fuentes):
        raise ErrorWazuh(errores[0])
    for e in errores:
        log.warning("Una de las fuentes de Wazuh no respondió: %s", e)
    return total
