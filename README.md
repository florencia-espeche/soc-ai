# SOC IA — Plataforma de Triage de Alertas con Wazuh e IA (Human-in-the-Loop)

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Flask](https://img.shields.io/badge/Flask-3.1%2B-lightgrey)
![Wazuh](https://img.shields.io/badge/Wazuh-4%20%26%205-00A9E0)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red)
![Tests](https://img.shields.io/badge/Tests-pytest-green)

**SOC IA** es una herramienta de soporte para **analistas de ciberseguridad (Blue Team / SOC L1–L2)** que automatiza la ingesta, normalización, correlación y pre-análisis de alertas de seguridad provenientes de **Wazuh** (o archivos de logs), asistida por **Claude (Anthropic)** bajo un enfoque estricto de **Human-in-the-Loop**, privacidad de datos y verificación contra alucinaciones.

> **Principio de diseño:** La IA **no cierra casos ni ejecuta acciones**. Redacta un borrador estructurado con evidencias verificadas, técnicas MITRE ATT&CK e indicadores de compromiso (IOCs), mientras que el analista humano valida, corrige y emite el veredicto final.

---

## ¿Qué problema resuelve en un SOC?

En entornos de monitoreo reales, los analistas enfrentan **fatiga de alertas**, eventos repetitivos de una misma regla o IP, datos sensibles expuestos en logs y presión para documentar incidentes con rapidez. **SOC IA** aborda estos desafíos mediante:

- **Correlación y reducción de ruido:** agrupa alertas repetidas por origen, regla, equipo e IP dentro de una ventana temporal configurable (`VENTANA_AGRUPACION_MINUTOS`), vinculando además casos relacionados de las últimas 24 horas.
- **Sanitización y seudonimización previa al LLM:** elimina credenciales/tokens y reemplaza usuarios, hostnames, correos e IPs internas (`RFC 1918`) antes de enviar telemetría fuera de la red local.
- **Triage verificable:** cruza automáticamente cada evidencia e IOC citado por la IA contra los registros originales para detectar alucinaciones o degradaciones injustificadas de severidad.
- **Entrenamiento de analistas:** incluye un **Modo Entrenamiento** que oculta la sugerencia de la IA hasta que el analista registra su propia clasificación, midiendo la concordancia y precisión en un panel de métricas.

---

## Arquitectura y Flujo de Datos

```mermaid
flowchart LR
    A["Wazuh Indexer (v4 / v5)<br/>o Archivos (JSON, JSONL, CSV, Log)"] --> B["Normalización y Correlación<br/>(normalizar.py / base.py)"]
    B --> C["Sanitización y Seudonimización<br/>(privacidad.py)"]
    C --> D["Motor de Análisis<br/>Claude API o Modo Simulado (ia.py)"]
    D --> E["Verificación Anti-Alucinación<br/>y Prompt Injection (ia.py)"]
    E --> F["Restauración de Entidades<br/>y Panel Web del Analista (web.py)"]
    F --> G["Validación Humana, Métricas<br/>y Exportación de Reporte (HTML/PDF/MD)"]
```

---

## Capacidades Clave de Ciberseguridad

### 1. Ingesta, Normalización y Correlación (`fuentes.py`, `normalizar.py`, `base.py`)
- Compatible con **Wazuh 4** (`wazuh-alerts-*`) y **Wazuh 5** (`wazuh-findings-v5-*`), con detección automática, paginación y ventana de solapamiento de 15 minutos para evitar pérdida de alertas indexadas con retraso.
- Importación manual desde el panel web o CLI para archivos **JSON, JSONL, CSV** (incluyendo exportaciones del panel de Wazuh) y **texto plano**.
- Agrupación de alertas en casos mediante clave SHA-256 (`origen`, `regla_id`, `equipo`, `ip_origen`) y correlación con casos relacionados en las últimas 24 horas.

### 2. Privacidad y Protección de Datos (`privacidad.py`)
Antes de enviar cualquier muestra de alerta a la API externa, el filtro de privacidad:
- **Elimina secretos de forma irreversible:** claves privadas PEM, tokens JWT, claves AWS (`AKIA`/`ASIA`), tokens de API (`sk-`, `ghp_`, `github_pat_`, `xox*`), cabeceras `Authorization`, contraseñas en URLs y parámetros de línea de comandos.
- **Seudonimiza entidades internas (`SEUDONIMIZAR=si`):** reemplaza usuarios, equipos, correos e IPs privadas (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) por identificadores estables (`USUARIO_1`, `EQUIPO_1`, `IP_INTERNA_1`, `CORREO_1`), restaurando los valores reales únicamente en el entorno local al recibir la respuesta.
- **Transparencia total:** cada caso muestra exactamente el payload sanitizado que fue enviado al modelo y el costo estimado de tokens.

### 3. Análisis Estructurado, Anti-Alucinación y Defensa contra Prompt Injection (`ia.py`)
- **Esquema estricto (Pydantic + JSON Schema):** genera título, veredicto (`verdadero_positivo`, `falso_positivo`, `requiere_investigacion`), prioridad, nivel de confianza, necesidad de escalamiento a L2, resumen ejecutivo, análisis técnico, evidencias, técnicas **MITRE ATT&CK**, IOCs y acciones priorizadas.
- **Verificación contra los datos reales (`verificar`):** comprueba que cada fragmento citado en `evidencias` e `indicadores` exista literalmente en las alertas enviadas, valida el formato de IDs MITRE (`TXXXX` / `TXXXX.XXX`) y alerta si la IA redujo la prioridad de una alerta que Wazuh marcó como `alta` o `critica`.
- **Defensa contra Prompt Injection en logs:** encapsula las alertas entre etiquetas `<caso>` escapando caracteres `<` y `>`, e implementa detección por patrones (`_MANIPULACION`) y bandera `texto_manipulador` para advertir cuando un atacante intenta inyectar instrucciones dentro de un registro (ej. User-Agent o payload web).

### 4. Seguridad del Panel Web (`web.py`)
- **Protección contra DNS Rebinding:** cuando corre en `127.0.0.1`, valida el encabezado `Host` permitiendo solo orígenes locales.
- **Protección CSRF y sesiones seguras:** tokens por sesión validados con `hmac.compare_digest`, cookies con `HttpOnly` y `SameSite=Strict`, clave de sesión generada con permisos `0o600` y autenticación opcional mediante `PANEL_CLAVE`.
- **Cabeceras de endurecimiento HTTP:** `Content-Security-Policy` restrictiva (`default-src 'self'`, `frame-ancestors 'none'`, `object-src 'none'`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin` y `Cache-Control: no-store`.

### 5. Control de Costos, Modo Simulado y Reportes (`trabajador.py`, `reporte.py`)
- **Tope de consumo:** `MAX_ANALISIS_HORA` limita la cantidad de análisis automáticos por hora.
- **Modo simulado integrado:** permite operar y demostrar toda la interfaz sin necesidad de una API key de Claude, utilizando reglas determinísticas de ejemplo.
- **Reportes exportables:** generación de reportes listos para imprimir, guardar en PDF o descargar en **Markdown**.

---

## Capturas del Panel

Las capturas corresponden al **modo simulado** con alertas ficticias. Al conectar una clave de Claude, la sugerencia, las evidencias y las métricas se completan con el análisis real.

**Lista de casos:** cada fila muestra la prioridad, el veredicto sugerido y el estado. El contorno punteado indica una sugerencia pendiente de validación humana.

![Lista de casos](docs/capturas/01-lista-de-casos.png)

**Detalle del caso (evidencias e IOCs):** cada evidencia cita el dato exacto de la alerta de origen; en el panel derecho el analista valida o corrige el veredicto y la prioridad.

![Caso con evidencias e IOC](docs/capturas/02-caso-evidencias.png)

**Métricas:** compara la tasa de acierto entre la IA y el analista frente a la decisión final, además del consumo de tokens y costo. *(Solo contabiliza casos validados con análisis real de Claude.)*

![Métricas](docs/capturas/03-metricas.png)

---

## Stack Tecnológico

- **Backend:** Python 3.10+, Flask, Waitress (servidor WSGI), Pydantic, SQLite
- **Integraciones:** Wazuh Indexer API (OpenSearch/Elasticsearch via `requests`), Anthropic SDK (`claude-sonnet-5-5`, `claude-haiku-5-5`, `claude-opus-5-5`)
- **Frontend:** HTML5 (Jinja2), CSS3, JavaScript vanilla (sin dependencias externas en tiempo de ejecución)
- **Testing:** `pytest`

---

## Estructura del Proyecto

```text
soc-ia/
├── soc_ia/
│   ├── __main__.py       # CLI: web, probar, importar, ejemplos
│   ├── config.py         # Carga y validación de variables de entorno (.env)
│   ├── fuentes.py        # Conector TLS/Auth para Wazuh Indexer 4 y 5
│   ├── normalizar.py     # Parsers (Wazuh 4/5, JSON, JSONL, CSV, texto) y deduplicación
│   ├── privacidad.py     # Redacción de secretos y seudonimización reversible
│   ├── ia.py             # Prompts, esquema Pydantic, verificación anti-alucinación y modo simulado
│   ├── base.py           # Persistencia SQLite, correlación temporal y métricas
│   ├── trabajador.py     # Worker en segundo plano para polling y análisis automático
│   ├── web.py            # Aplicación Flask con endurecimiento HTTP/CSRF
│   ├── reporte.py        # Formateo y exportación de reportes (HTML/Markdown)
│   ├── ejemplos/         # Casos de práctica precargados
│   ├── templates/        # Vistas Jinja2 del panel SOC
│   └── static/           # CSS, JS y recursos locales
├── simulador/
│   └── generar_alertas.py # Generador de alertas sintéticas (ataques y falsos positivos)
├── tests/                # Suite de pruebas unitarias e integración
├── .env.example          # Plantilla de configuración documentada
├── iniciar.sh / iniciar.bat # Scripts de arranque automático con entorno virtual
└── requirements.txt
```

---

## Inicio Rápido

### 1. Probar en 1 minuto (Modo Simulado, sin API Key ni Wazuh)
Requiere **Python 3.10+**.

- **Linux / macOS:**
  ```bash
  ./iniciar.sh
  ```
- **Windows:**
  Doble clic en `iniciar.bat` (o ejecutar `iniciar.bat` desde terminal).

Luego abrí `http://127.0.0.1:8600` en el navegador y seleccioná **Cargar casos de práctica** para explorar el flujo completo de triage, evidencias, métricas y reportes.

### 2. Conectar Claude y/o Wazuh (Opcional — Integración Wazuh en vivo: *WIP*)
Al iniciar por primera vez se crea `.env` a partir de `.env.example`:
- **Claude:** agregá tu clave en `ANTHROPIC_API_KEY` y elegí `MODELO` (ej. `claude-sonnet-5-5`).
- **Wazuh *(WIP)*:** el conector (`soc_ia/fuentes.py`) está implementado y cubierto por tests unitarios con mocks para Wazuh 4 y 5, pero la **validación end-to-end contra un laboratorio Docker en vivo** se encuentra en progreso. Configurá `WAZUH_URL`, `WAZUH_USUARIO`, `WAZUH_CLAVE` y `WAZUH_CERTIFICADO_CA` (o `WAZUH_VERIFICAR_TLS=no` únicamente en laboratorio local).
- **Verificar conexiones:**
  ```bash
  ./iniciar.sh probar
  ```

---

## Simulador de Alertas y CLI

El proyecto incluye un generador de alertas ficticias en formato Wazuh 4 (`RFC 5737` IPs de documentación y dominios `.example`) que mezcla ataques reales y falsos positivos para entrenar triage:

```bash
# Generar simulador/alertas.jsonl
python3 simulador/generar_alertas.py

# Importar alertas desde la CLI
./iniciar.sh importar simulador/alertas.jsonl
```

---

## Testing

La suite de pruebas cubre normalización de logs, redacción de secretos y seudonimización, verificación de respuestas de IA, conector de Wazuh y controles de seguridad del panel web (`tests/`):

```bash
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest
```

*(En Windows, usar `.venv\Scripts\python.exe`.)*

---

## Seguridad y Uso Responsable

- **No publicar la carpeta `datos/`:** contiene la base SQLite con las alertas originales sin seudonimizar y `sesion.key`.
- **Datos corporativos:** aunque el módulo de privacidad filtra secretos y entidades internas, no garantiza detección del 100% en formatos no estándar; no utilizar con logs reales de una organización sin autorización previa.
- **Plataformas de práctica:** diseñado para laboratorios locales propios (ej. Wazuh en Docker) y casos sintéticos, respetando las políticas de uso aceptable de plataformas externas (como TryHackMe, que prohíbe conectar agentes de IA o scripts automatizados a sus máquinas).

---

## Estado y Próximos Pasos (WIP)

- [x] Ingesta y normalización de alertas (JSON, JSONL, CSV, logs y estructura Wazuh 4/5).
- [x] Sanitización de secretos, seudonimización reversible y defensa contra *prompt injection*.
- [x] Panel web endurecido, modo simulado, modo entrenamiento, métricas y exportación de reportes.
- [ ] **Prueba end-to-end con Wazuh en laboratorio Docker (WIP):** despliegue de `wazuh-docker` local, generación de alertas reales desde agentes (ej. fuerza bruta SSH / reglas personalizadas) y captura de métricas con análisis real de Claude.
