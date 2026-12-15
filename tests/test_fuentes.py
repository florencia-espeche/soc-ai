from datetime import datetime, timedelta, timezone

import pytest

from soc_ia.config import Config
from soc_ia.fuentes import ErrorWazuh, Indexer, sincronizar
from soc_ia.normalizar import leer_fecha


def indexer_falso(docs4=(), docs5=(), codigo=200):
    """Aplica de verdad el filtro de fecha, el de severidad, el orden y el tamaño."""
    def responder(p):
        if codigo != 200:
            return codigo, {}
        ruta = p["ruta"].split("?")[0]
        if ruta == "/":
            return 200, {"cluster_name": "wazuh"}
        docs = docs4 if "alerts" in ruta else docs5
        if ruta.endswith("_count"):
            return 200, {"count": len(docs)}
        (campo, rango), = p["cuerpo"]["query"]["bool"]["filter"][0]["range"].items()
        nivel = p["cuerpo"]["query"]["bool"]["filter"][1]
        ms = lambda d: int(leer_fecha(d[campo]).timestamp() * 1000)
        cumple = ((lambda d: d["rule"]["level"] >= nivel["range"]["rule.level"]["gte"]) if "range" in nivel
                  else (lambda d: d["wazuh"]["rule"]["level"] in nivel["terms"]["wazuh.rule.level"]))
        sel = sorted((d for d in docs if ms(d) >= rango["gte"] and cumple(d)), key=ms)[:p["cuerpo"]["size"]]
        return 200, {"timed_out": False, "_shards": {"failed": 0}, "hits": {"hits": [{"_id": str(id(d)), "_source": d} for d in sel]}}
    return responder


def v4(momento, n, nivel=10):
    return {"timestamp": momento.strftime("%Y-%m-%dT%H:%M:%S.") + f"{momento.microsecond // 1000:03d}+0000", "id": str(n),
            "rule": {"level": nivel, "description": "r", "id": "1"}, "agent": {"id": "1", "name": "a"}}


def v5(momento, n, nivel="high"):
    return {"@timestamp": momento.isoformat(), "event": {"doc_id": str(n)}, "wazuh": {"rule": {"id": "u", "title": "t", "level": nivel}, "agent": {"name": "b"}}}


def configurar(tmp_path, url, **kw):
    return Config(wazuh_url=url, wazuh_usuario="u", wazuh_clave="c", carpeta_datos=tmp_path, automatico=False, **kw)


AHORA = datetime.now(timezone.utc)


def test_lee_las_dos_versiones_y_no_repite(servidor, base, tmp_path):
    s = servidor(indexer_falso([v4(AHORA - timedelta(minutes=5), 1), v4(AHORA, 2, 5)], [v5(AHORA, 1), v5(AHORA, 2, "low")]))
    c = configurar(tmp_path, s.url)
    assert sincronizar(c, base) == {"alertas": 2, "casos": 2}
    assert sincronizar(c, base) == {"alertas": 0, "casos": 0}
    assert s.pedidos[0]["cabeceras"]["Authorization"].startswith("Basic ")


def test_alerta_indexada_tarde(servidor, base, tmp_path):
    docs = [v4(AHORA, 1)]
    c = configurar(tmp_path, servidor(indexer_falso(docs)).url, wazuh_version="4")
    sincronizar(c, base)
    docs.append(v4(AHORA - timedelta(minutes=10), 2))
    assert sincronizar(c, base)["alertas"] == 1


def test_paginas_y_muchas_en_el_mismo_instante(servidor, base, tmp_path):
    docs = [v4(AHORA - timedelta(minutes=30), i) for i in range(1300)] + [v4(AHORA - timedelta(seconds=700 - i), 5000 + i) for i in range(700)]
    c = configurar(tmp_path, servidor(indexer_falso(docs)).url)
    assert sincronizar(c, base)["alertas"] == 2000


def test_fecha_futura_no_bloquea(servidor, base, tmp_path):
    docs = [v4(AHORA + timedelta(days=30), 1)]
    c = configurar(tmp_path, servidor(indexer_falso(docs)).url, wazuh_version="4")
    sincronizar(c, base)
    docs.append(v4(AHORA, 2))
    assert sincronizar(c, base)["alertas"] == 1


@pytest.mark.parametrize("codigo,texto", [(401, "clave"), (403, "permiso"), (503, "503"), (302, "302")])
def test_errores(servidor, base, tmp_path, codigo, texto):
    with pytest.raises(ErrorWazuh, match=texto):
        sincronizar(configurar(tmp_path, servidor(indexer_falso(codigo=codigo)).url), base)


def test_sin_conexion(base, tmp_path):
    with pytest.raises(ErrorWazuh, match="conexión"):
        sincronizar(configurar(tmp_path, "http://127.0.0.1:9"), base)


def test_resultado_incompleto_no_avanza(servidor, base, tmp_path):
    s = servidor(lambda p: (200, {"_shards": {"failed": 1}, "hits": {"hits": []}}))
    with pytest.raises(ErrorWazuh):
        sincronizar(configurar(tmp_path, s.url), base)


def test_probar(servidor, tmp_path):
    assert "Wazuh 4: 1" in Indexer(configurar(tmp_path, servidor(indexer_falso([v4(AHORA, 1)])).url)).probar()


def test_orden_probar(servidor, tmp_path, monkeypatch, capsys):
    from soc_ia.__main__ import main
    claude = servidor(lambda p: (200, {"id": "claude-sonnet-5-5", "type": "model", "display_name": "x", "created_at": "2026-01-01T00:00:00Z"}))
    wazuh = servidor(indexer_falso([v4(AHORA, 1)]))
    for k, v in {"ANTHROPIC_BASE_URL": claude.url, "SOCIA_ANTHROPIC_API_KEY": "x", "SOCIA_WAZUH_URL": wazuh.url, "SOCIA_WAZUH_USUARIO": "u", "SOCIA_WAZUH_CLAVE": "c"}.items():
        monkeypatch.setenv(k, v)
    assert main(["probar"]) == 0
    assert "Modelo claude-sonnet-5-5" in capsys.readouterr().out
    assert claude.pedidos[0]["ruta"] == "/v1/models/claude-sonnet-5-5"
