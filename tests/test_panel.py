from conftest import RESPUESTA

import pytest

from soc_ia import config as cfg
from soc_ia.ejemplos import cargar_ejemplos
from soc_ia.reporte import a_html, codigo, neutralizar
from soc_ia.trabajador import Trabajador

DECISION = {"analista": "Pepe", "veredicto": "verdadero_positivo", "prioridad": "alta", "comentario": "", "cuerpo": "## Resumen\n\nTexto final."}


def procesar(panel):
    while panel.trabajador.analizar_uno():
        pass


def texto(r):
    return r.get_data(as_text=True)


def test_recorrido_completo(panel, base, config, cliente_claude):
    config.api_key = "x"
    panel.trabajador._cliente, servidor = cliente_claude()
    assert "8 casos de práctica cargados" in texto(panel.enviar("/ejemplos"))
    assert not servidor.pedidos, "cargar ejemplos no debe gastar"
    panel.enviar("/analizar-nuevos")
    procesar(panel)
    assert len(servidor.pedidos) == 8
    assert "Para validar" in texto(panel.get("/"))
    assert "BORRADOR SIN VALIDAR" in texto(panel.get("/casos/1/reporte"))
    a = base.analisis(1)["id"]
    r = panel.enviar("/casos/1/validar", analisis_id=a, **{**DECISION, "prioridad": "critica"})
    assert r.status_code == 422 and "Explicá el motivo" in texto(r) and "Texto final." in texto(r)
    assert "validado" in texto(panel.enviar("/casos/1/validar", analisis_id=a, **DECISION))
    final = texto(panel.get("/casos/1/reporte.md"))
    assert "Validado por Pepe" in final and "Texto final." in final and "BORRADOR" not in final
    assert "100 %" in texto(panel.get("/metricas"))
    assert "Caso reabierto" in texto(panel.enviar("/casos/1/reabrir"))
    assert base.caso(1)["estado"] == "analizado"
    assert "Decisiones anteriores" in texto(panel.get("/casos/1"))


def test_modo_simulado_se_declara(panel):
    panel.enviar("/ejemplos")
    procesar(panel)
    assert "Ninguna IA evaluó este caso" in texto(panel.get("/casos/1"))
    assert "modo simulado, sin IA" in texto(panel.get("/casos/1/reporte.md"))


def test_entrenamiento_oculta_la_ia(panel, base, config, cliente_claude):
    config.api_key = "x"
    panel.trabajador._cliente, _ = cliente_claude()
    panel.enviar("/ejemplos")
    panel.enviar("/analizar-nuevos")
    procesar(panel)
    panel.enviar("/entrenamiento", activo="si")
    for ruta in ("/", "/casos/1"):
        assert RESPUESTA["titulo"] not in texto(panel.get(ruta))
    assert "clasificación inicial" in texto(panel.get("/casos/1/reporte.md", follow_redirects=True))
    assert RESPUESTA["titulo"] not in texto(panel.enviar("/casos/1/validar", analisis_id=base.analisis(1)["id"], **DECISION))
    r = texto(panel.enviar("/casos/1/previa", analista="Pepe", veredicto="falso_positivo", prioridad="baja"))
    assert RESPUESTA["titulo"] in r and "La IA sugiere otra cosa" in r


def test_validar_un_analisis_viejo_se_rechaza(panel, base):
    panel.enviar("/ejemplos")
    procesar(panel)
    viejo = base.analisis(1)["id"]
    panel.enviar("/casos/1/analizar")
    procesar(panel)
    r = panel.enviar("/casos/1/validar", analisis_id=viejo, **{**DECISION, "comentario": "ok"})
    assert "análisis más nuevo" in texto(r) and base.caso(1)["estado"] == "analizado"


def test_clasificar_sin_ia(panel, base, config):
    config.api_key = "x"
    panel.enviar("/ejemplos")
    assert "validado" in texto(panel.enviar("/casos/1/validar", **DECISION))
    assert "sin asistencia de la IA" in texto(panel.get("/casos/1/reporte.md"))


def test_csrf_y_host(panel):
    assert panel.post("/ejemplos").status_code == 400
    assert panel.get("/", headers={"Host": "malo.example"}).status_code == 400
    assert panel.get("/", headers={"Host": "localhost:8600"}).status_code == 200


def test_contenido_hostil_se_escapa(panel, base):
    malo = '<script>alert(1)</script>'
    panel.enviar("/importar", texto='{"rule":{"level":12,"id":"1","description":"' + malo + '"},"full_log":"' + malo + '"}', analizar="si")
    procesar(panel)
    for ruta in ("/", "/casos/1", "/casos/1/reporte"):
        assert malo not in texto(panel.get(ruta))


def test_paginas_de_error(panel):
    assert panel.get("/casos/999").status_code == 404
    assert panel.get("/nada").status_code == 404
    assert panel.get("/casos/1/validar").status_code in (404, 405)
    assert "vacío" in texto(panel.enviar("/importar", texto="   ")) or "Elegí un archivo" in texto(panel.enviar("/importar", texto=" "))


def test_busqueda_con_comodines(panel):
    panel.enviar("/ejemplos")
    assert "No hay casos que coincidan" in texto(panel.get("/?q=%25%25"))
    assert "web-01" in texto(panel.get("/?q=web-01"))


def test_borrar_ejemplos(panel, base):
    panel.enviar("/importar", texto='{"rule":{"level":12,"id":"1","description":"propia"}}')
    panel.enviar("/ejemplos")
    procesar(panel)
    panel.enviar("/casos/2/validar", analisis_id=base.analisis(2)["id"], **{**DECISION, "comentario": "x"})
    assert "8 casos de práctica borrados" in texto(panel.enviar("/ejemplos", accion="borrar"))
    assert base.listar("todos")[1] == 1


def test_agrupacion(base):
    r = base.ingresar(cargar_ejemplos(), 60)
    assert r == {"alertas": 34, "casos": 8}
    assert base.ingresar(cargar_ejemplos(), 60) == {"alertas": 0, "casos": 0}


def test_alertas_nuevas_tras_validar_abren_otro_caso(base):
    alertas = [a for a in cargar_ejemplos() if a.regla_id == "5712"]
    base.ingresar(alertas[:5], 60)
    base.validar(1, None, "Pepe", "verdadero_positivo", "alta", "", "x")
    assert base.ingresar(alertas[5:], 60) == {"alertas": 7, "casos": 1}
    assert base.caso(1)["cantidad"] == 5 and base.caso(2)["cantidad"] == 7


def test_tope_por_hora(panel, config, cliente_claude):
    config.api_key, config.max_por_hora = "x", 2
    panel.trabajador._cliente, servidor = cliente_claude()
    panel.enviar("/ejemplos")
    panel.enviar("/analizar-nuevos")
    procesar(panel)
    assert len(servidor.pedidos) == 2 and panel.trabajador.en_pausa


def test_fallo_transitorio_reintenta_y_definitivo_no(panel, base, config, cliente_claude):
    config.api_key = "x"
    panel.enviar("/ejemplos")
    for codigo, estado in ((529, "en_cola"), (401, "error")):
        panel.trabajador._cliente, _ = cliente_claude(codigo=codigo)
        panel.enviar("/casos/1/analizar") if codigo == 529 else panel.enviar("/casos/2/analizar")
        panel.trabajador.analizar_uno()
        assert base.caso(1 if codigo == 529 else 2)["estado"] == estado


def test_recupera_casos_interrumpidos(base, config):
    base.ingresar(cargar_ejemplos(), 60, automatico=True)
    base.tomar()
    t = Trabajador(config, base)
    t.base.recuperar_interrumpidos()
    assert "analizando" not in base.contar()


def test_reporte_neutraliza():
    assert neutralizar("ip", "198.51.100.7") == "198[.]51[.]100[.]7"
    assert neutralizar("ip", "10.0.0.1") == "10.0.0.1"
    assert neutralizar("url", "http://malo.example/a") == "hxxp://malo[.]example/a"
    assert "<img" not in a_html("![x](http://malo.example/a.png) <img src=x>") and "<a " not in a_html("[x](http://malo.example)")
    assert codigo("a`b") == "``a`b``"


def test_configuracion(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("ANTHROPIC_API_KEY=abc\nSEVERIDAD_MINIMA=crítica\nANALISIS_AUTOMATICO=sí\n", encoding="utf-8")
    c = cfg.cargar(env)
    assert c.api_key == "abc" and c.severidad_minima == "critica" and c.automatico and "abc" not in repr(c)
    for malo in ("HOST=0.0.0.0", "WAZUH_URL=http://192.168.1.5:9200\nWAZUH_USUARIO=a\nWAZUH_CLAVE=b", "WAZUH_URL=https://x:9200", "PUERTO=hola", "SEUDONIMIZAR=quizas"):
        env.write_text(malo, encoding="utf-8")
        with pytest.raises(cfg.ErrorConfiguracion):
            cfg.cargar(env)


def test_clave_del_panel(config, base):
    config.panel_clave = "una-clave-larga"
    from soc_ia.web import crear_app
    n = crear_app(config, base, Trabajador(config, base)).test_client()
    assert n.get("/").headers["Location"] == "/ingresar" and n.get("/estado").status_code == 401
    with n.session_transaction() as s:
        token = s["csrf"]
    assert n.post("/ingresar", data={"csrf": token, "clave": "una-clave-larga"}).headers["Location"] == "/"
    assert n.get("/").status_code == 200
