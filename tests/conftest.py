import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import anthropic
import pytest

from soc_ia.base import Base
from soc_ia.config import Config
from soc_ia.trabajador import Trabajador
from soc_ia.web import crear_app

for k in list(os.environ):
    if k.startswith("SOCIA_"):
        del os.environ[k]

RESPUESTA = {
    "titulo": "Fuerza bruta SSH contra web-01", "veredicto": "verdadero_positivo", "prioridad": "alta", "confianza": "alta",
    "escalar": True, "justificacion": "Hay muchos intentos desde una IP.", "resumen": "Alguien intentó entrar.",
    "analisis_tecnico": "Intentos repetidos por SSH.",
    "evidencias": [{"campo": "data.srcip", "valor": "198.51.100.23", "interpretacion": "Origen externo."},
                   {"campo": "data.srcip", "valor": "192.0.2.99", "interpretacion": "Dato inventado."}],
    "tecnicas": [{"id": "T1110.001", "nombre": "Password Guessing", "tactica": "Acceso a credenciales"}],
    "indicadores": [{"tipo": "ip", "valor": "198.51.100.23"}],
    "acciones": [{"urgencia": "inmediata", "accion": "Bloquear la IP."}], "preguntas": ["¿Hubo ingresos?"], "texto_manipulador": False,
}


class Servidor:
    """Servidor HTTP local que simula la API de Claude o el indexer de Wazuh."""

    def __init__(self, responder):
        self.pedidos = []
        yo = self

        class Manejador(BaseHTTPRequestHandler):
            def _atender(self):
                n = int(self.headers.get("Content-Length") or 0)
                crudo = self.rfile.read(n)
                pedido = {"metodo": self.command, "ruta": self.path, "cuerpo": json.loads(crudo) if crudo else None, "cabeceras": dict(self.headers)}
                yo.pedidos.append(pedido)
                codigo, datos = responder(pedido)
                salida = json.dumps(datos).encode()
                self.send_response(codigo)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(salida)))
                self.end_headers()
                self.wfile.write(salida)

            do_GET = do_POST = _atender

            def log_message(self, *a):
                pass

        self._http = ThreadingHTTPServer(("127.0.0.1", 0), Manejador)
        self.url = f"http://127.0.0.1:{self._http.server_port}"
        threading.Thread(target=self._http.serve_forever, daemon=True).start()

    def cerrar(self):
        self._http.shutdown()
        self._http.server_close()


@pytest.fixture
def servidor():
    abiertos = []

    def crear(responder):
        s = Servidor(responder)
        abiertos.append(s)
        return s

    yield crear
    for s in abiertos:
        s.cerrar()


def mensaje_claude(contenido, stop="end_turn"):
    return {"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-sonnet-5-5", "stop_reason": stop, "stop_sequence": None,
            "content": [{"type": "text", "text": contenido if isinstance(contenido, str) else json.dumps(contenido)}],
            "usage": {"input_tokens": 3000, "output_tokens": 1000}}


@pytest.fixture
def cliente_claude(servidor):
    def crear(respuesta=None, codigo=200, stop="end_turn"):
        if codigo != 200:
            cuerpo = {"type": "error", "error": {"type": "x", "message": "detalle del error"}}
        else:
            cuerpo = mensaje_claude(RESPUESTA if respuesta is None else respuesta, stop)
        s = servidor(lambda p: (codigo, cuerpo))
        return anthropic.Anthropic(api_key="clave-de-prueba", base_url=s.url, max_retries=0), s
    return crear


@pytest.fixture
def config(tmp_path):
    return Config(carpeta_datos=tmp_path / "datos")


@pytest.fixture
def base(config):
    return Base(config.base)


@pytest.fixture
def panel(config, base):
    trabajador = Trabajador(config, base)
    app = crear_app(config, base, trabajador)
    navegador = app.test_client()
    navegador.get("/")

    def enviar(ruta, **datos):
        with navegador.session_transaction() as s:
            datos["csrf"] = s["csrf"]
        return navegador.post(ruta, data=datos, follow_redirects=True, content_type="multipart/form-data")

    navegador.enviar = enviar
    navegador.trabajador = trabajador
    return navegador
