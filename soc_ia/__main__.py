"""Uso: python -m soc_ia [web | probar | importar ARCHIVO | ejemplos]"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from . import VERSION
from .base import Base
from .config import ErrorConfiguracion, cargar


def _probar(config) -> int:
    import anthropic

    from .fuentes import ErrorWazuh, Indexer
    from .ia import crear_cliente

    fallas = 0
    if config.simulado:
        print("Claude: sin clave. El programa usa el modo simulado.")
    else:
        try:
            modelo = crear_cliente(config).models.retrieve(config.modelo)
            print(f"Claude: conectado. Modelo {modelo.id}.")
        except anthropic.AnthropicError as e:
            fallas += 1
            motivo = {401: "la clave no es válida", 403: "la clave no tiene permiso", 404: f"el modelo {config.modelo} no existe"}.get(
                getattr(e, "status_code", None), "no hay conexión o el servicio no respondió")
            print(f"Claude: error, {motivo}.")
    if not config.wazuh_configurado:
        print("Wazuh: sin configurar. Se pueden importar alertas a mano.")
    else:
        try:
            print("Wazuh: " + Indexer(config).probar())
        except ErrorWazuh as e:
            fallas += 1
            print(f"Wazuh: error. {e}")
    return 1 if fallas else 0


def main(argumentos: list[str] | None = None) -> int:
    for salida in (sys.stdout, sys.stderr):
        if hasattr(salida, "reconfigure"):
            salida.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser(prog="soc_ia", description="Triage de alertas de Wazuh asistido por Claude.")
    p.add_argument("--version", action="version", version=VERSION)
    sub = p.add_subparsers(dest="orden")
    sub.add_parser("web", help="abre el panel del analista (opción por defecto)")
    sub.add_parser("probar", help="comprueba la conexión con Claude y con Wazuh")
    sub.add_parser("ejemplos", help="carga los casos de práctica")
    i = sub.add_parser("importar", help="carga alertas desde un archivo JSON, JSONL, CSV o de texto")
    i.add_argument("archivo", type=Path)
    a = p.parse_args(argumentos)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S")
    for nombre in ("httpx", "httpx2", "httpcore", "anthropic"):
        logging.getLogger(nombre).setLevel(logging.WARNING)
    try:
        config = cargar()
    except ErrorConfiguracion as e:
        print(f"Error en la configuración: {e}", file=sys.stderr)
        return 2

    if a.orden == "probar":
        return _probar(config)
    base = Base(config.base)
    if a.orden in ("importar", "ejemplos"):
        from .ejemplos import cargar_ejemplos
        from .normalizar import FormatoInvalido, importar
        try:
            alertas = cargar_ejemplos() if a.orden == "ejemplos" else importar(
                a.archivo.read_text(encoding="utf-8", errors="replace"), a.archivo.name)
        except (FormatoInvalido, OSError) as e:
            print(f"No se pudo importar: {e}", file=sys.stderr)
            return 1
        r = base.ingresar(alertas, config.ventana_minutos)
        print(f"{r['alertas']} alertas nuevas en {r['casos']} casos nuevos.")
        return 0

    from waitress import create_server

    from .trabajador import Trabajador
    from .web import crear_app

    trabajador = Trabajador(config, base)
    try:
        servidor = create_server(crear_app(config, base, trabajador), host=config.host, port=config.puerto, threads=8)
    except OSError:
        print(f"El puerto {config.puerto} está ocupado. Cambiá PUERTO en el archivo .env.", file=sys.stderr)
        return 1
    trabajador.iniciar()
    print(f"\nSOC IA {VERSION}")
    print(f"Panel:  http://{config.host}:{config.puerto}")
    print(f"Claude: {'modo simulado, sin clave' if config.simulado else config.modelo}")
    print(f"Wazuh:  {config.wazuh_url or 'sin configurar'}")
    print("Para cerrar: Ctrl + C\n", flush=True)
    try:
        servidor.run()
    except KeyboardInterrupt:
        pass
    finally:
        trabajador.detener()
        servidor.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
