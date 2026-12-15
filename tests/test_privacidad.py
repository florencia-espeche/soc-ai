import pytest

from soc_ia.normalizar import normalizar
from soc_ia.privacidad import Filtro, quitar_secretos


@pytest.mark.parametrize("texto,secreto", [
    ("mysql --password=Verano2026 -u x", "Verano2026"), ("curl -H 'Authorization: Bearer abc.def-123'", "abc.def-123"),
    ("https://ana:clave99@host/x", "clave99"), ('{"api_key": "valor-123"}', "valor-123"), ("net use --password Hola123", "Hola123"),
    ("AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP"), ("contraseña: hola", "hola"), ("DB_PASSWORD='a b c'", "a b c"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----", "MIIabc"), ("pwd=secreta1", "secreta1"),
    ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.firma123", "eyJzdWIiOiIxMjM0In0"),
])
def test_secretos(texto, secreto):
    assert secreto not in quitar_secretos(texto)


def test_no_borra_lo_util():
    for t in ("Failed password for invalid user admin from 1.2.3.4", "ana : TTY=pts/0 ; PWD=/home/ana ; USER=root ; COMMAND=/bin/su"):
        assert quitar_secretos(t) == t


def alerta(**data):
    return normalizar({"rule": {"level": 10, "description": "d", "id": "1"}, "agent": {"id": "1", "name": "conta-07", "ip": "10.0.5.47"}, "data": data,
                       "full_log": "EMPRESA\\mlopez en conta-07 (10.0.5.47) desde 198.51.100.7, escribió a ana@empresa.com, root"})


def test_seudonimos_ida_y_vuelta():
    a = alerta(win={"eventdata": {"targetUserName": "mlopez"}})
    f = Filtro(True, [a], ["db-01"])
    enviado = str(f.aplicar({"x": a.cruda, "otro": "caso en db-01"}))
    for dato in ("mlopez", "conta-07", "10.0.5.47", "ana@empresa.com", "db-01"):
        assert dato not in enviado
    assert "198.51.100.7" in enviado and "root" in enviado
    assert f.restaurar(f.aplicar({"t": a.registro}))["t"] == a.registro


def test_campo_secreto_y_ruta():
    f = Filtro(False)
    assert f.aplicar({"password": "x1", "pwd": "/home/ana"}) == {"password": "[SECRETO]", "pwd": "/home/ana"}


def test_diez_usuarios_no_se_confunden():
    alertas = [alerta(srcuser=f"persona{i}x") for i in range(12)]
    f = Filtro(True, alertas)
    texto = " ".join(f"persona{i}x" for i in range(12))
    assert f.restaurar(f.texto(texto)) == texto
