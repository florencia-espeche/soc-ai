import json
from datetime import datetime, timezone

import pytest

from soc_ia.ejemplos import cargar_ejemplos
from soc_ia.normalizar import FormatoInvalido, importar, leer_fecha, normalizar, severidad_v4

V4 = {"timestamp": "2026-12-15T10:00:00.123+0000", "id": "1765792800.1", "rule": {"level": 10, "description": "sshd: brute force", "id": "5712", "mitre": {"id": ["T1110"]}},
      "agent": {"id": "001", "name": "web-01", "ip": "10.0.0.5"}, "manager": {"name": "m"}, "data": {"srcip": "::ffff:198.51.100.7", "srcuser": "admin"}, "full_log": "Failed password"}
V5 = {"@timestamp": "2026-12-15T10:00:00.123456789Z", "event": {"original": "log", "doc_id": "abc"}, "source": {"ip": ["198.51.100.7"]}, "user": {"name": "ana"},
      "wazuh": {"agent": {"id": "1", "name": "dc-01", "host": {"ip": ["10.0.0.9"]}}, "rule": {"id": "uuid-1", "title": "Regla", "level": "high", "tags": ["high", "attack.t1003.001"]}}}


def test_fechas():
    esperado = datetime(2026, 12, 15, 10, 0, 0, 123000, tzinfo=timezone.utc)
    for texto in ("2026-12-15T10:00:00.123+0000", "2026-12-15T10:00:00.123Z", "2026-12-15T07:00:00.123-03:00", "1797328800123"):
        assert leer_fecha(texto) == esperado
    assert leer_fecha("2026-12-15T10:00:00.123456789Z").microsecond == 123456
    assert leer_fecha("Dec 15, 2026 @ 10:00:00.123").microsecond == 123000
    for malo in ("", None, "ayer", "2026-99-99T10:00:00Z", True):
        assert leer_fecha(malo) is None


def test_severidad_v4():
    assert [severidad_v4(n) for n in (0, 2, 3, 6, 7, 11, 12, 14, 15, 16)] == ["informativa", "informativa", "baja", "baja", "media", "media", "alta", "alta", "critica", "critica"]


def test_wazuh4():
    a = normalizar({"_id": "x", "_source": V4})
    assert (a.origen, a.severidad, a.equipo, a.ip_origen, a.usuario, a.mitre) == ("wazuh4", "media", "web-01", "198.51.100.7", "admin", ["T1110"])
    assert a.id == normalizar(V4).id


def test_wazuh5():
    a = normalizar(V5)
    assert (a.origen, a.severidad, a.equipo, a.equipo_ip, a.ip_origen, a.usuario, a.mitre) == ("wazuh5", "alta", "dc-01", "10.0.0.9", "198.51.100.7", "ana", ["T1003.001"])


def test_mismo_id_de_muestra_no_colisiona():
    otra = {**V4, "timestamp": "2026-12-15T11:00:00.000+0000"}
    assert normalizar(V4).id != normalizar(otra).id


def test_importar_formatos():
    assert len(importar(json.dumps([V4, V5]))) == 2
    assert len(importar(json.dumps(V4) + "\n" + json.dumps(V5) + "\n", "alerts.json")) == 2
    assert len(importar(json.dumps({"hits": {"hits": [{"_source": V4}]}}))) == 1
    assert len(importar("﻿" + json.dumps(V4, indent=2))) == 1
    assert len(importar(json.dumps([V4, V4]))) == 1


def test_importar_csv_del_panel():
    texto = ('timestamp,"agent.name","rule.description","rule.level","rule.id","data.srcip","rule.mitre.id"\n'
             '"Dec 15, 2026 @ 10:00:00.000","web-01","sshd: brute force","10","5712","198.51.100.7","T1110, T1021"\n')
    a = importar(texto, "export.csv")[0]
    assert (a.origen, a.severidad, a.equipo, a.ip_origen, a.mitre) == ("wazuh4", "media", "web-01", "198.51.100.7", ["T1110", "T1021"])


def test_importar_texto():
    a = importar("Severity: High\nTitle: Phishing reportado\nHost: pc-1\nSource IP: 203.0.113.5")[0]
    assert (a.titulo, a.severidad, a.equipo, a.ip_origen) == ("Phishing reportado", "alta", "pc-1", "203.0.113.5")
    b = importar("Dec 15 sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2")[0]
    assert (b.origen, b.ip_origen) == ("manual", "203.0.113.9")
    assert importar("[ERROR] algo falló en 203.0.113.4")[0].ip_origen == "203.0.113.4"


@pytest.mark.parametrize("malo", ["", "   ", "[]", "[1,2]", '{"a": ', '{"a":1}\n{"b":'])
def test_importar_invalido(malo):
    with pytest.raises(FormatoInvalido):
        importar(malo)


def test_datos_raros_no_rompen():
    for d in ({"rule": {"level": "x", "description": None}}, {"rule": {"level": 1e400}}, {"wazuh": {"rule": {}}}, {"a": None}, {"rule": {"level": 5}, "data": "texto", "agent": []},
              {"wazuh": {"rule": {"level": ["high"], "mitre": []}}, "source": "x"}):
        assert normalizar(d).titulo


def test_ejemplos():
    a = cargar_ejemplos()
    assert len({x.clave for x in a}) == 8
    assert {x.origen for x in a} == {"wazuh4", "wazuh5"}
