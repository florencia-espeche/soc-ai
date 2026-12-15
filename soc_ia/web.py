"""Panel web del analista."""

from __future__ import annotations

import hmac
import json
import secrets
import time
from typing import Any
from urllib.parse import urlsplit

from flask import Flask, Response, abort, flash, g, jsonify, redirect, render_template, request, session, url_for

from . import VERSION, reporte
from .base import Base, Conflicto
from .config import Config
from .ejemplos import cargar_ejemplos
from .fuentes import ErrorWazuh
from .ia import PRIORIDADES, VEREDICTOS
from .normalizar import FormatoInvalido, importar, leer_fecha
from .trabajador import Trabajador

POR_PAGINA = 50


def _clave_sesion(config: Config) -> str:
    ruta = config.carpeta_datos / "sesion.key"
    if not ruta.exists():
        ruta.parent.mkdir(parents=True, exist_ok=True)
        ruta.write_text(secrets.token_hex(32), encoding="ascii")
        ruta.chmod(0o600)
    return ruta.read_text(encoding="ascii").strip()


def crear_app(config: Config, base: Base, trabajador: Trabajador) -> Flask:
    app = Flask(__name__)
    app.config.update(SECRET_KEY=_clave_sesion(config), MAX_CONTENT_LENGTH=25 * 1024 * 1024, MAX_FORM_MEMORY_SIZE=25 * 1024 * 1024,
                      SESSION_COOKIE_NAME="soc_ia", SESSION_COOKIE_SAMESITE="Strict", SESSION_COOKIE_HTTPONLY=True)
    app.jinja_env.trim_blocks = app.jinja_env.lstrip_blocks = True

    def entrenamiento() -> bool:
        valor = base.leer_valor("entrenamiento")
        return config.entrenamiento if valor is None else valor == "si"

    # ------------------------------------------------------------ seguridad

    @app.before_request
    def proteger():
        # Con el panel en 127.0.0.1, solo se aceptan nombres locales: evita ataques de DNS rebinding.
        if config.solo_local:
            try:
                nombre = urlsplit("//" + request.host).hostname
            except ValueError:
                nombre = None
            if nombre not in ("127.0.0.1", "localhost", "::1", config.host.strip("[]").lower()):
                abort(400, "Dirección no permitida.")
        if request.endpoint == "static":
            return None
        session.setdefault("csrf", secrets.token_hex(16))
        if request.method == "POST" and not hmac.compare_digest(
                request.form.get("csrf", "").encode(), session["csrf"].encode()):
            abort(400, "La página venció. Volvé atrás, recargala y probá de nuevo.")
        if config.panel_clave and not session.get("ingreso") and request.endpoint != "ingresar":
            if request.endpoint == "estado":
                abort(401)
            return redirect(url_for("ingresar"))
        g.entrenamiento = entrenamiento()
        return None

    @app.after_request
    def cabeceras(r: Response) -> Response:
        r.headers["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; "
                                                "form-action 'self'; frame-ancestors 'none'")
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["Referrer-Policy"] = "same-origin"
        if request.endpoint != "static":
            r.headers["Cache-Control"] = "no-store"
        return r

    @app.context_processor
    def comunes() -> dict[str, Any]:
        return {"config_app": config, "csrf": session.get("csrf", ""), "etiqueta": reporte.etiqueta, "numero": reporte.numero,
                "fecha": reporte.fecha_local, "trabajador": trabajador, "version": VERSION, "analista": session.get("analista", ""),
                "entrenamiento": g.get("entrenamiento", False), "PRIORIDADES": PRIORIDADES, "VEREDICTOS": VEREDICTOS}

    @app.template_filter("hace")
    def hace(valor: str) -> str:
        f = leer_fecha(valor)
        if not f:
            return "sin fecha"
        s = int(time.time() - f.timestamp())
        if s < 60:
            return "recién"
        for limite, divisor, uno, varios in ((3600, 60, "minuto", "minutos"), (86400, 3600, "hora", "horas"), (10**12, 86400, "día", "días")):
            if s < limite:
                n = s // divisor
                return f"hace {n} {uno if n == 1 else varios}"
        return ""

    @app.template_filter("dinero")
    def dinero(valor: float | None) -> str:
        return "sin precio conocido" if valor is None else f"USD {valor:.4f}".replace(".", ",")

    @app.template_filter("bonito")
    def bonito(valor: Any) -> str:
        return json.dumps(valor, ensure_ascii=False, indent=2)

    for codigo in (400, 404, 405, 413):
        @app.errorhandler(codigo)
        def error(e, codigo=codigo):
            texto = {404: "Esa página o ese caso no existe.", 405: "Esa acción no está disponible desde esta dirección.",
                     413: "El archivo supera los 25 MB."}.get(codigo, e.description)
            return render_template("error.html", mensaje=texto), codigo

    @app.errorhandler(Conflicto)
    def conflicto(e):
        flash(str(e), "error")
        caso_id = (request.view_args or {}).get("caso_id")
        return redirect(url_for("caso", caso_id=caso_id) if caso_id else url_for("inicio"))

    # ------------------------------------------------------------ ingreso

    @app.route("/ingresar", methods=["GET", "POST"])
    def ingresar():
        if not config.panel_clave or session.get("ingreso"):
            return redirect(url_for("inicio"))
        if request.method == "POST":
            if hmac.compare_digest(request.form.get("clave", "").encode(), config.panel_clave.encode()):
                session["ingreso"] = True
                return redirect(url_for("inicio"))
            time.sleep(1)
            flash("La clave no es correcta.", "error")
        return render_template("ingresar.html")

    @app.post("/salir")
    def salir():
        session.clear()
        return redirect(url_for("inicio"))

    # ------------------------------------------------------------ casos

    def firma(caso_id: int | None = None) -> str:
        if caso_id:
            c = base.caso(caso_id)
            return f"{c['estado']}:{c['error']}" if c else ""
        n = base.contar()
        return ",".join(f"{k}{v}" for k, v in sorted(n.items())) + f":{trabajador.wazuh['estado']}:{trabajador.en_pausa}"

    @app.get("/")
    def inicio():
        vista = request.args.get("vista", "pendientes")
        if vista not in ("pendientes", "validados", "todos"):
            vista = "pendientes"
        texto = request.args.get("q", "").strip()[:100]
        pagina = min(max(request.args.get("pagina", 1, type=int), 1), 10**6)
        casos, total = base.listar(vista, texto, pagina, POR_PAGINA, sin_ia=g.entrenamiento)
        cuentas = base.contar()
        for c in casos:
            c["oculto"] = bool(g.entrenamiento and c["resultado"] and not c["con_previa"] and c["estado"] != "validado")
        return render_template("inicio.html", casos=casos, total=total, vista=vista, q=texto, pagina=pagina,
                               paginas=max(1, -(-total // POR_PAGINA)), cuentas=cuentas, firma=firma(),
                               total_casos=sum(cuentas.values()), ejemplos=base.contar_ejemplos())

    @app.get("/estado")
    def estado():
        caso_id = request.args.get("caso", type=int)
        return jsonify(firma=firma(caso_id))

    def obtener(caso_id: int) -> dict[str, Any]:
        c = base.caso(caso_id)
        if not c:
            abort(404)
        return c

    def analisis_mostrado(c: dict[str, Any], vigente: dict[str, Any] | None) -> dict[str, Any] | None:
        """Un caso validado muestra el análisis que vio el analista al decidir."""
        return base.analisis_por_id(vigente["analisis_id"]) if vigente else base.analisis(c["id"])

    @app.get("/casos/<int:caso_id>")
    def caso(caso_id: int):
        c = obtener(caso_id)
        historial = base.validaciones(caso_id)
        vigente = next((v for v in historial if v["vigente"]), None)
        analisis = analisis_mostrado(c, vigente)
        previa = base.previa(caso_id)
        alertas = base.alertas(caso_id, 200)
        return render_template(
            "caso.html", c=c, a=analisis, r=analisis["resultado"] if analisis else None, vigente=vigente,
            anteriores=[v for v in historial if not v["vigente"]], previa=previa,
            oculto=g.entrenamiento and not previa and not vigente,
            alertas=alertas, relacionados=base.relacionados(c), firma=firma(caso_id),
            cuerpo=(historial[0]["cuerpo"] if historial and not vigente and historial[0]["analisis_id"] == (analisis or {}).get("id")
                    else reporte.cuerpo(c, analisis)),
            cuerpo_html=reporte.a_html(vigente["cuerpo"]) if vigente else "",
            sin_cubrir=c["cantidad"] - analisis["alertas_cubiertas"] if analisis and not vigente else 0)

    @app.post("/casos/<int:caso_id>/analizar")
    def analizar(caso_id: int):
        obtener(caso_id)
        base.encolar(caso_id)
        trabajador.avisar()
        return redirect(url_for("caso", caso_id=caso_id))

    @app.post("/analizar-nuevos")
    def analizar_nuevos():
        n = base.encolar_nuevos()
        trabajador.avisar()
        flash(f"{n} casos enviados a analizar." if n != 1 else "1 caso enviado a analizar.", "ok")
        return redirect(url_for("inicio"))

    def decision() -> tuple[str, str, str]:
        analista = " ".join(request.form.get("analista", "").split())[:80]
        veredicto, prioridad = request.form.get("veredicto", ""), request.form.get("prioridad", "")
        if not analista:
            raise Conflicto("Escribí tu nombre: queda registrado en la decisión.")
        if veredicto not in VEREDICTOS or prioridad not in PRIORIDADES:
            raise Conflicto("Elegí un veredicto y una prioridad.")
        session["analista"] = analista
        return analista, veredicto, prioridad

    @app.post("/casos/<int:caso_id>/previa")
    def previa(caso_id: int):
        obtener(caso_id)
        base.guardar_previa(caso_id, *decision())
        return redirect(url_for("caso", caso_id=caso_id))

    @app.post("/casos/<int:caso_id>/validar")
    def validar(caso_id: int):
        c = obtener(caso_id)
        comentario = request.form.get("comentario", "").strip()[:4000]
        cuerpo = request.form.get("cuerpo", "").replace("\r\n", "\n").strip()[:100_000]
        analisis_id = request.form.get("analisis_id", type=int)

        def rechazar(mensaje: str):
            # Se vuelve a mostrar lo escrito para que el analista no lo pierda.
            flash(mensaje, "error")
            analisis = base.analisis(caso_id)
            pv = base.previa(caso_id)
            return render_template(
                "caso.html", c=c, a=analisis, r=analisis["resultado"] if analisis else None, vigente=None, anteriores=[],
                previa=pv, oculto=g.entrenamiento and not pv, alertas=base.alertas(caso_id, 200),
                relacionados=base.relacionados(c), firma=firma(caso_id), cuerpo=cuerpo, cuerpo_html="",
                sin_cubrir=c["cantidad"] - analisis["alertas_cubiertas"] if analisis else 0, escrito=request.form), 422

        try:
            analista, veredicto, prioridad = decision()
        except Conflicto as e:
            return rechazar(str(e))
        if not cuerpo:
            return rechazar("El reporte no puede quedar vacío.")
        if g.entrenamiento and not base.previa(caso_id):
            raise Conflicto("En modo entrenamiento, primero registrá tu clasificación inicial.")
        a = base.analisis(caso_id)
        if a and (veredicto, prioridad) != (a["resultado"]["veredicto"], a["resultado"]["prioridad"]) and not comentario:
            return rechazar("Cambiaste la sugerencia de la IA. Explicá el motivo en el comentario.")
        try:
            base.validar(caso_id, analisis_id, analista, veredicto, prioridad, comentario, cuerpo)
        except Conflicto as e:
            return rechazar(str(e))
        flash(f"Caso {reporte.numero(caso_id)} validado.", "ok")
        return redirect(url_for("caso", caso_id=caso_id))

    @app.post("/casos/<int:caso_id>/reabrir")
    def reabrir(caso_id: int):
        obtener(caso_id)
        base.reabrir(caso_id)
        flash("Caso reabierto. La decisión anterior queda en el historial.", "ok")
        return redirect(url_for("caso", caso_id=caso_id))

    def armar_reporte(caso_id: int) -> str:
        c = obtener(caso_id)
        vigente = next((v for v in base.validaciones(caso_id) if v["vigente"]), None)
        if g.entrenamiento and not vigente and not base.previa(caso_id):
            raise Conflicto("En modo entrenamiento, primero registrá tu clasificación inicial.")
        return reporte.completo(c, analisis_mostrado(c, vigente), vigente, config.organizacion)

    @app.get("/casos/<int:caso_id>/reporte")
    def ver_reporte(caso_id: int):
        return render_template("reporte.html", contenido=reporte.a_html(armar_reporte(caso_id)), caso_id=caso_id)

    @app.get("/casos/<int:caso_id>/reporte.md")
    def bajar_reporte(caso_id: int):
        return Response(armar_reporte(caso_id), mimetype="text/markdown",
                        headers={"Content-Disposition": f"attachment; filename={reporte.numero(caso_id)}.md"})

    # ------------------------------------------------------------ ingreso de alertas

    @app.post("/sincronizar")
    def sincronizar():
        if not config.wazuh_configurado:
            flash("Wazuh no está configurado. Completá WAZUH_URL en el archivo .env.", "error")
        else:
            try:
                r = trabajador.sincronizar()
                flash(f"Wazuh: {r['alertas']} alertas nuevas, {r['casos']} casos nuevos.", "ok")
            except ErrorWazuh as e:
                flash(str(e), "error")
        return redirect(url_for("inicio"))

    @app.route("/importar", methods=["GET", "POST"])
    def pagina_importar():
        texto = ""
        if request.method == "POST":
            archivo = request.files.get("archivo")
            texto = request.form.get("texto", "")
            try:
                if archivo and archivo.filename:
                    alertas = importar(archivo.read().decode("utf-8", errors="replace"), archivo.filename)
                elif texto.strip():
                    alertas = importar(texto)
                else:
                    raise FormatoInvalido("Elegí un archivo o pegá al menos una alerta.")
                r = base.ingresar(alertas, config.ventana_minutos, automatico=request.form.get("analizar") == "si")
                trabajador.avisar()
                if r["alertas"]:
                    flash(f"{r['alertas']} alertas importadas, {r['casos']} casos nuevos.", "ok")
                else:
                    flash("Esas alertas ya estaban cargadas.", "ok")
                return redirect(url_for("inicio"))
            except FormatoInvalido as e:
                flash(str(e), "error")
        return render_template("importar.html", texto=texto, ejemplos=base.contar_ejemplos())

    @app.post("/ejemplos")
    def ejemplos():
        if request.form.get("accion") == "borrar":
            n = base.borrar_ejemplos()
            flash(f"{n} casos de práctica borrados.", "ok")
        else:
            r = base.ingresar(cargar_ejemplos(), config.ventana_minutos, automatico=config.simulado)
            trabajador.avisar()
            flash(f"{r['casos']} casos de práctica cargados." if r["casos"] else "Los casos de práctica ya estaban cargados.", "ok")
        return redirect(url_for("inicio"))

    @app.post("/entrenamiento")
    def cambiar_entrenamiento():
        activo = request.form.get("activo") == "si"
        base.guardar_valor("entrenamiento", "si" if activo else "no")
        flash("Modo entrenamiento activado: primero clasificás vos, después ves a la IA." if activo
              else "Modo entrenamiento desactivado.", "ok")
        return redirect(url_for("inicio"))

    # ------------------------------------------------------------ métricas

    @app.get("/metricas")
    def metricas():
        m = base.metricas()
        pares = m["pares"]

        def porcentaje(x: str, y: str, filas: list[dict[str, Any]]) -> int | None:
            return round(100 * sum(p[x] == p[y] for p in filas) / len(filas)) if filas else None

        con_previa = [p for p in pares if p["previa_veredicto"]]
        return render_template(
            "metricas.html", m=m, pares=pares[:100],
            ia={"veredicto": porcentaje("veredicto", "ia_veredicto", pares), "prioridad": porcentaje("prioridad", "ia_prioridad", pares),
                "total": len(pares)},
            persona={"veredicto": porcentaje("previa_veredicto", "veredicto", con_previa),
                     "prioridad": porcentaje("previa_prioridad", "prioridad", con_previa), "total": len(con_previa)})

    return app
