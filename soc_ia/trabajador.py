"""Hilo de fondo: consulta Wazuh y procesa la cola de análisis."""

from __future__ import annotations

import logging
import threading
import time
from typing import Any

from .base import Base
from .config import Config
from .fuentes import ErrorWazuh, sincronizar
from .ia import Analisis, ErrorIA, analizar, crear_cliente
from .normalizar import ahora, iso

log = logging.getLogger(__name__)
MAX_INTENTOS = 5


class Trabajador:
    def __init__(self, config: Config, base: Base, cliente: Any = None):
        self.config, self.base = config, base
        self._cliente = cliente
        self._parar = threading.Event()
        self._despertar = threading.Event()
        self._sincronizando = threading.Lock()
        self.wazuh: dict[str, str] = {"estado": "sin_configurar" if not config.wazuh_configurado else "pendiente",
                                      "mensaje": "", "momento": ""}
        self.en_pausa = False

    # ------------------------------------------------------------ Wazuh

    def sincronizar(self) -> dict[str, int]:
        with self._sincronizando:
            try:
                r = sincronizar(self.config, self.base)
            except ErrorWazuh as e:
                self.wazuh = {"estado": "error", "mensaje": str(e), "momento": iso(ahora())}
                raise
            self.wazuh = {"estado": "ok", "mensaje": "", "momento": iso(ahora())}
        self.avisar()
        return r

    # ------------------------------------------------------------ análisis

    def analizar_uno(self) -> bool:
        """Procesa un caso de la cola. Devuelve False si no había trabajo posible."""
        if not self.config.simulado and self.base.pedidos_ultima_hora() >= self.config.max_por_hora:
            self.en_pausa = True
            return False
        self.en_pausa = False
        caso = self.base.tomar()
        if not caso:
            return False
        try:
            # Los datos se leen después de tomar el caso para incluir las alertas recién llegadas.
            caso = self.base.caso(caso["id"])
            alertas = self.base.alertas(caso["id"])
            relacionados = [{k: r[k] for k in ("titulo", "severidad", "equipo", "ip_origen", "cantidad", "primera", "ultima")}
                            for r in self.base.relacionados(caso)]
            if not self.config.simulado:
                self._cliente = self._cliente or crear_cliente(self.config)
                self.base.anotar_pedido()
            a: Analisis = analizar(self.config, caso, alertas, relacionados, self._cliente)
            self.base.guardar_analisis(caso["id"], a, caso["cantidad"])
        except ErrorIA as e:
            espera = 60 * 2 ** caso["intentos"] if e.reintentable and caso["intentos"] < MAX_INTENTOS else None
            self.base.fallar(caso["id"], str(e), espera)
            log.warning("Caso %s: %s", caso["id"], e)
        except Exception:
            log.exception("Error inesperado al analizar el caso %s", caso["id"])
            self.base.fallar(caso["id"], "Error inesperado del programa. El detalle está en la consola.", None)
        return True

    # ------------------------------------------------------------ ciclo

    def avisar(self) -> None:
        self._despertar.set()

    def iniciar(self) -> None:
        self.base.recuperar_interrumpidos()
        threading.Thread(target=self._ciclo_analisis, name="analisis", daemon=True).start()
        if self.config.wazuh_configurado:
            threading.Thread(target=self._ciclo_wazuh, name="wazuh", daemon=True).start()

    def detener(self) -> None:
        self._parar.set()
        self._despertar.set()

    def _ciclo_analisis(self) -> None:
        while not self._parar.is_set():
            self._despertar.clear()
            try:
                trabajo = self.analizar_uno()
            except Exception:
                log.exception("Falló el ciclo de análisis")
                trabajo = False
                time.sleep(2)
            if not trabajo:
                self._despertar.wait(5)

    def _ciclo_wazuh(self) -> None:
        while not self._parar.is_set():
            try:
                r = self.sincronizar()
                if r["alertas"]:
                    log.info("Wazuh: %s alertas nuevas en %s casos nuevos", r["alertas"], r["casos"])
            except ErrorWazuh as e:
                log.warning("Wazuh: %s", e)
            except Exception:
                log.exception("Falló la lectura de Wazuh")
                self.wazuh = {"estado": "error", "mensaje": "Error inesperado. El detalle está en la consola.", "momento": iso(ahora())}
            self._parar.wait(self.config.intervalo)
