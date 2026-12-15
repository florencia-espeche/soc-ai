"""Configuración leída del archivo .env."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import dotenv_values

RAIZ = Path(__file__).resolve().parent.parent
SEVERIDADES = ("informativa", "baja", "media", "alta", "critica")


class ErrorConfiguracion(Exception):
    """La configuración tiene un valor inválido."""


@dataclass
class Config:
    api_key: str = field(default="", repr=False)
    modelo: str = "claude-sonnet-5-5"
    wazuh_url: str = ""
    wazuh_usuario: str = ""
    wazuh_clave: str = field(default="", repr=False)
    wazuh_version: str = "auto"
    wazuh_ca: str = ""
    wazuh_verificar_tls: bool = True
    severidad_minima: str = "media"
    intervalo: int = 60
    horas_iniciales: int = 24
    automatico: bool = True
    max_por_hora: int = 30
    ventana_minutos: int = 60
    seudonimizar: bool = True
    host: str = "127.0.0.1"
    puerto: int = 8600
    panel_clave: str = field(default="", repr=False)
    entrenamiento: bool = False
    organizacion: str = "Laboratorio SOC"
    carpeta_datos: Path = RAIZ / "datos"

    @property
    def base(self) -> Path:
        return self.carpeta_datos / "soc_ia.db"

    @property
    def simulado(self) -> bool:
        return not self.api_key

    @property
    def wazuh_configurado(self) -> bool:
        return bool(self.wazuh_url)

    @property
    def solo_local(self) -> bool:
        return es_local(self.host)


def es_local(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _si_no(nombre: str, valor: str) -> bool:
    v = valor.strip().lower()
    if v in ("si", "sí", "s", "true", "1", "yes"):
        return True
    if v in ("no", "n", "false", "0"):
        return False
    raise ErrorConfiguracion(f"{nombre} debe ser si o no. Valor actual: {valor}")


def _entero(nombre: str, valor: str, minimo: int, maximo: int) -> int:
    try:
        n = int(valor)
    except ValueError:
        raise ErrorConfiguracion(f"{nombre} debe ser un número entero. Valor actual: {valor}") from None
    if not minimo <= n <= maximo:
        raise ErrorConfiguracion(f"{nombre} debe estar entre {minimo} y {maximo}. Valor actual: {n}")
    return n


def cargar(ruta: Path | None = None) -> Config:
    """Lee .env. Las variables de entorno del sistema tienen prioridad."""
    ruta = ruta or RAIZ / ".env"
    valores = {k: v for k, v in dotenv_values(ruta, encoding="utf-8-sig").items() if v is not None}

    def leer(nombre: str, defecto: str = "") -> str:
        valor = os.environ.get(f"SOCIA_{nombre}", valores.get(nombre, ""))
        return valor.strip() or defecto

    severidad = leer("SEVERIDAD_MINIMA", "media").lower().replace("í", "i")
    if severidad not in SEVERIDADES:
        raise ErrorConfiguracion("SEVERIDAD_MINIMA debe ser informativa, baja, media, alta o critica.")
    version = leer("WAZUH_VERSION", "auto").lower()
    if version not in ("auto", "4", "5"):
        raise ErrorConfiguracion("WAZUH_VERSION debe ser auto, 4 o 5.")

    url = leer("WAZUH_URL").rstrip("/")
    if url:
        partes = urlsplit(url)
        if partes.scheme not in ("http", "https") or not partes.hostname:
            raise ErrorConfiguracion("WAZUH_URL debe tener la forma https://equipo:9200")
        if partes.scheme == "http" and not es_local(partes.hostname):
            raise ErrorConfiguracion("WAZUH_URL debe usar https: la clave viajaría sin cifrar.")
        if not leer("WAZUH_USUARIO") or not leer("WAZUH_CLAVE"):
            raise ErrorConfiguracion("Falta WAZUH_USUARIO o WAZUH_CLAVE.")
    ca = leer("WAZUH_CERTIFICADO_CA")
    if ca and not Path(ca).is_file():
        raise ErrorConfiguracion(f"No existe el archivo indicado en WAZUH_CERTIFICADO_CA: {ca}")

    c = Config(
        api_key=leer("ANTHROPIC_API_KEY"),
        modelo=leer("MODELO", "claude-sonnet-5-5"),
        wazuh_url=url,
        wazuh_usuario=leer("WAZUH_USUARIO"),
        wazuh_clave=leer("WAZUH_CLAVE"),
        wazuh_version=version,
        wazuh_ca=ca,
        wazuh_verificar_tls=_si_no("WAZUH_VERIFICAR_TLS", leer("WAZUH_VERIFICAR_TLS", "si")),
        severidad_minima=severidad,
        intervalo=_entero("INTERVALO_SEGUNDOS", leer("INTERVALO_SEGUNDOS", "60"), 10, 86400),
        horas_iniciales=_entero("HORAS_INICIALES", leer("HORAS_INICIALES", "24"), 1, 8760),
        automatico=_si_no("ANALISIS_AUTOMATICO", leer("ANALISIS_AUTOMATICO", "si")),
        max_por_hora=_entero("MAX_ANALISIS_HORA", leer("MAX_ANALISIS_HORA", "30"), 1, 10000),
        ventana_minutos=_entero("VENTANA_AGRUPACION_MINUTOS", leer("VENTANA_AGRUPACION_MINUTOS", "60"), 1, 1440),
        seudonimizar=_si_no("SEUDONIMIZAR", leer("SEUDONIMIZAR", "si")),
        host=leer("HOST", "127.0.0.1"),
        puerto=_entero("PUERTO", leer("PUERTO", "8600"), 1, 65535),
        panel_clave=leer("PANEL_CLAVE"),
        entrenamiento=_si_no("MODO_ENTRENAMIENTO", leer("MODO_ENTRENAMIENTO", "no")),
        organizacion=leer("ORGANIZACION", "Laboratorio SOC"),
        carpeta_datos=Path(leer("CARPETA_DATOS", str(RAIZ / "datos"))),
    )
    if not c.solo_local and len(c.panel_clave) < 10:
        raise ErrorConfiguracion(
            "El panel quedaría visible en la red. Definí PANEL_CLAVE con al menos 10 caracteres o usá HOST=127.0.0.1"
        )
    return c
