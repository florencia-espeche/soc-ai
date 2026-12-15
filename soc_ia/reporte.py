"""Redacción del reporte en Markdown y su versión imprimible."""

from __future__ import annotations

import re
from typing import Any

from markdown_it import MarkdownIt

from .normalizar import leer_fecha
from .privacidad import ip_interna

ETIQUETAS = {
    "verdadero_positivo": "Verdadero positivo", "falso_positivo": "Falso positivo",
    "requiere_investigacion": "Requiere investigación", "critica": "Crítica", "alta": "Alta", "media": "Media",
    "baja": "Baja", "informativa": "Informativa", "inmediata": "Inmediata", "hoy": "Hoy", "seguimiento": "Seguimiento",
    "ip": "IP", "dominio": "Dominio", "url": "URL", "hash": "Hash", "archivo": "Archivo", "usuario": "Usuario",
    "proceso": "Proceso", "otro": "Otro", "nuevo": "Nuevo", "en_cola": "En cola", "analizando": "Analizando",
    "analizado": "Para validar", "validado": "Validado", "error": "Con error",
    "wazuh4": "Wazuh 4", "wazuh5": "Wazuh 5", "manual": "Importado",
}
_md = MarkdownIt("commonmark", {"html": False}).enable("table").disable(["image", "link", "autolink", "reference"])


def etiqueta(valor: str | None) -> str:
    return ETIQUETAS.get(valor or "", valor or "Sin dato")


def numero(caso_id: int) -> str:
    return f"SOC-{caso_id:04d}"


def fecha_local(valor: str | None) -> str:
    f = leer_fecha(valor)
    return f.astimezone().strftime("%d/%m/%Y %H:%M:%S") if f else "Sin dato"


def prosa(texto: str) -> str:
    """Evita que un texto influido por un atacante inserte HTML o enlaces en el reporte."""
    return re.sub(r"\]\s*\(", "] (", texto.replace("<", "&lt;")).strip()


def codigo(texto: str) -> str:
    texto = re.sub(r"\s+", " ", texto).strip()
    marcas = "`" * (max((len(x) for x in re.findall(r"`+", texto)), default=0) + 1)
    margen = " " if texto.startswith("`") or texto.endswith("`") else ""
    return f"{marcas}{margen}{texto}{margen}{marcas}"


def neutralizar(tipo: str, valor: str) -> str:
    """198.51.100.7 pasa a 198[.]51[.]100[.]7 para que nadie lo abra por error."""
    if tipo not in ("ip", "dominio", "url") or (tipo == "ip" and ip_interna(valor)):
        return valor
    return re.sub(r"(?i)^http", "hxxp", valor).replace(".", "[.]")


def cuerpo(caso: dict[str, Any], analisis: dict[str, Any] | None) -> str:
    """Texto editable del reporte. No incluye veredicto ni prioridad: los fija el analista."""
    if not analisis:
        return ("## Resumen\n\nCompletar con lo ocurrido.\n\n## Análisis técnico\n\nCompletar con la investigación.\n\n"
                "## Acciones recomendadas\n\n- Completar con las acciones.\n")
    r = analisis["resultado"]
    partes = [f"## Resumen\n\n{prosa(r['resumen'])}", f"## Análisis técnico\n\n{prosa(r['analisis_tecnico'])}"]
    if r["evidencias"]:
        partes.append("## Evidencias\n\n" + "\n".join(
            f"- {codigo(e['campo'])}: {codigo(e['valor'])}. {prosa(e['interpretacion'])}"
            + ("" if e["verificada"] else " **(sin verificar en las alertas)**") for e in r["evidencias"]))
    if r["indicadores"]:
        partes.append("## Indicadores de compromiso\n\n" + "\n".join(
            f"- {etiqueta(i['tipo'])}: {codigo(neutralizar(i['tipo'], i['valor']))}"
            + ("" if i["verificado"] else " **(sin verificar en las alertas)**") for i in r["indicadores"]))
    if r["tecnicas"]:
        partes.append("## MITRE ATT&CK\n\n" + "\n".join(
            f"- {prosa(t['id'])}: {prosa(t['nombre'])} ({prosa(t['tactica'])})" for t in r["tecnicas"]))
    if r["acciones"]:
        partes.append("## Acciones recomendadas\n\n" + "\n".join(
            f"- **{etiqueta(a['urgencia'])}:** {prosa(a['accion'])}" for a in r["acciones"]))
    if r["preguntas"]:
        partes.append("## Puntos por comprobar\n\n" + "\n".join(f"- {prosa(p)}" for p in r["preguntas"]))
    return "\n\n".join(partes) + "\n"


def _celda(texto: str) -> str:
    return prosa(re.sub(r"\s+", " ", texto or "")).replace("|", "\\|") or "Sin dato"


def completo(caso: dict[str, Any], analisis: dict[str, Any] | None, validacion: dict[str, Any] | None, organizacion: str) -> str:
    """Reporte final si está validado. Si no, un borrador marcado como tal."""
    r = analisis["resultado"] if analisis else None
    lineas = [f"# Reporte {numero(caso['id'])}: {_celda(caso['titulo'])}", ""]
    if validacion:
        lineas += [f"**Validado por {_celda(validacion['analista'])} el {fecha_local(validacion['creado'])}**", ""]
    else:
        lineas += ["**BORRADOR SIN VALIDAR. Ningún analista confirmó este contenido.**", ""]
    datos = [("Organización", organizacion)]
    if validacion:
        datos += [("Veredicto", etiqueta(validacion["veredicto"])), ("Prioridad", etiqueta(validacion["prioridad"]))]
    elif r:
        datos += [("Veredicto sugerido", etiqueta(r["veredicto"])), ("Prioridad sugerida", etiqueta(r["prioridad"]))]
    datos += [("Equipo", caso["equipo"]), ("IP de origen", neutralizar("ip", caso["ip_origen"])),
              ("Regla de Wazuh", caso["regla_id"]), ("Severidad en Wazuh", etiqueta(caso["severidad"])),
              ("Alertas agrupadas", str(caso["cantidad"])), ("Primera alerta", fecha_local(caso["primera"])),
              ("Última alerta", fecha_local(caso["ultima"]))]
    lineas += ["| Dato | Valor |", "| --- | --- |"] + [f"| {k} | {_celda(v)} |" for k, v in datos] + [""]
    lineas += [(validacion["cuerpo"] if validacion else cuerpo(caso, analisis)).strip(), "", "## Trazabilidad", ""]
    if r:
        origen = "modo simulado, sin IA" if analisis["motor"] == "simulado" else analisis["modelo"]
        lineas += ["| | Sugerencia de la IA | Decisión del analista |", "| --- | --- | --- |",
                   f"| Veredicto | {etiqueta(r['veredicto'])} | {etiqueta(validacion['veredicto']) if validacion else 'Pendiente'} |",
                   f"| Prioridad | {etiqueta(r['prioridad'])} | {etiqueta(validacion['prioridad']) if validacion else 'Pendiente'} |", "",
                   f"Borrador generado por {origen} el {fecha_local(analisis['creado'])}.", ""]
        if caso["cantidad"] > analisis["alertas_cubiertas"]:
            lineas += [f"El análisis cubrió {analisis['alertas_cubiertas']} de las {caso['cantidad']} alertas del caso.", ""]
    else:
        lineas += ["Clasificado por el analista sin asistencia de la IA.", ""]
    if validacion and validacion["comentario"]:
        lineas += [f"Comentario del analista: {prosa(validacion['comentario'])}", ""]
    return "\n".join(lineas).strip() + "\n"


def a_html(markdown: str) -> str:
    return _md.render(markdown)
