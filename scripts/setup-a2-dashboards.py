#!/usr/bin/env python3
"""
Builds and uploads the 5 organized Assignment 2 (NS + NM) Kibana dashboards
onto a2-elastic (Kibana/Elasticsearch 8.19.26).

Usage on a2-elastic (10.11.11.205):
    source /root/lab5.sh
    python3 /root/setup-a2-dashboards.py
"""

import base64
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request

ES_URL = os.environ.get("ES", "https://node1.local:9200").rstrip("/")
KB_URL = os.environ.get("KB", "https://10.11.11.205:5601").rstrip("/")
ES_USER = os.environ.get("ES_USER", "elastic")
ES_PASS = os.environ.get("ELASTIC_PASSWORD", "")

if not ES_PASS:
    sys.stderr.write("ERROR: ELASTIC_PASSWORD environment variable is empty. Run: source /root/lab5.sh\n")
    sys.exit(1)

AUTH_HEADER = "Basic " + base64.b64encode(f"{ES_USER}:{ES_PASS}".encode("utf-8")).decode("ascii")
SSL_CTX = ssl._create_unverified_context()

CAPTURE_FROM = "2026-12-06T15:55:00.000Z"
CAPTURE_TO = "2026-12-07T21:05:00.000Z"


def http_json(url: str, method: str = "GET", body: dict | None = None, timeout: int = 30) -> tuple[int, dict | str]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {
        "Authorization": AUTH_HEADER,
        "kbn-xsrf": "lab5",
        "Content-Type": "application/json",
    }
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=SSL_CTX, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw


def esql_type_to_lens(es_type: str) -> str:
    t = (es_type or "").lower()
    if t in ("date", "datetime", "date_nanos"):
        return "date"
    if t in ("long", "integer", "short", "byte", "double", "float", "half_float", "scaled_float", "unsigned_long"):
        return "number"
    return "string"


def run_and_inspect_esql(esql: str) -> tuple[list[dict], int, float, str | None]:
    t0 = time.time()
    status, res = http_json(f"{ES_URL}/_query", method="POST", body={"query": esql}, timeout=30)
    elapsed = time.time() - t0
    if status != 200 or not isinstance(res, dict):
        return [], 0, elapsed, f"HTTP {status}: {res}"
    cols = res.get("columns", [])
    rows = res.get("values", [])
    return cols, len(rows), elapsed, None


def nav_banner(active_id: str, title: str, bullets: list[str]) -> str:
    links = [
        ("01 Resumen", "a2-dashboard-general"),
        ("02 Capacidad (P7)", "a2-dashboard-capacity"),
        ("03 Dispositivos (P8)", "a2-dashboard-devices"),
        ("04 Auditoría IoT", "a2-dashboard-iot"),
        ("05 Seguridad + Alertas", "a2-dashboard-security"),
    ]
    nav_items = []
    for label, did in links:
        url = f"/app/dashboards#/view/{did}"
        if did == active_id:
            nav_items.append(f"**[{label}]({url})**")
        else:
            nav_items.append(f"[{label}]({url})")
    nav_line = " | ".join(nav_items) + " | [Discover](/app/discover) | [Alert Rules](/app/management/insightsAndAlerting/triggersActions/rules) | [Topología Web ↗](http://10.11.11.205:8080)"
    bullet_lines = "\n".join(f"* {b}" for b in bullets)
    return f"### {title}\n\n{nav_line}\n\n**Qué demuestra este panel en la defensa:**\n{bullet_lines}\n"


def make_markdown_panel(panel_id: str, x: int, y: int, w: int, h: int, title: str, markdown: str) -> dict:
    return {
        "type": "visualization",
        "panelIndex": panel_id,
        "title": "",
        "gridData": {"x": x, "y": y, "w": w, "h": h, "i": panel_id},
        "embeddableConfig": {
            "enhancements": {},
            "savedVis": {
                "title": title,
                "description": "",
                "type": "markdown",
                "params": {
                    "fontSize": 10,
                    "markdown": markdown,
                    "openLinksInNewTab": False,
                },
                "uiState": {},
                "data": {
                    "aggs": [],
                    "searchSource": {
                        "query": {"language": "kuery", "query": ""},
                        "filter": [],
                    },
                },
            },
        },
    }


def make_lens_panel(spec: dict, cols_meta: list[dict]) -> dict:
    pid = spec["id"]
    layer_id = f"layer-{pid}"
    kind = spec["kind"]  # "table" | "xy" | "metric"
    esql = spec["esql"]

    col_lookup = {c["name"]: c["type"] for c in cols_meta}
    lens_cols = []
    col_id_by_name = {}
    for c in cols_meta:
        cname = c["name"]
        cid = f"col-{pid}-{cname}"
        col_id_by_name[cname] = cid
        es_type = c["type"]
        lens_cols.append({
            "columnId": cid,
            "fieldName": cname,
            "meta": {
                "type": esql_type_to_lens(es_type),
                "esType": es_type,
            },
        })

    if kind == "table":
        viz_type = "lnsDatatable"
        vis_cfg = {
            "layerId": layer_id,
            "layerType": "data",
            "columns": [{"columnId": col_id_by_name[c["name"]], "isTransposed": False} for c in cols_meta],
            "pagination": {"size": spec.get("page_size", 15)},
        }
    elif kind == "xy":
        viz_type = "lnsXY"
        x_col = spec["x"]
        y_cols = spec["y"] if isinstance(spec["y"], list) else [spec["y"]]
        for req_col in [x_col] + y_cols:
            if req_col not in col_lookup:
                raise ValueError(f"Panel {pid}: column '{req_col}' not in ES|QL output {list(col_lookup.keys())}")
        series_type = spec.get("series", "bar_horizontal")
        vis_cfg = {
            "legend": {"isVisible": spec.get("legend", False), "position": "right"},
            "valueLabels": "hide",
            "preferredSeriesType": series_type,
            "layers": [
                {
                    "layerId": layer_id,
                    "layerType": "data",
                    "seriesType": series_type,
                    "position": "top",
                    "showGridlines": False,
                    "xAccessor": col_id_by_name[x_col],
                    "accessors": [col_id_by_name[yc] for yc in y_cols],
                }
            ],
        }
    elif kind == "metric":
        viz_type = "lnsMetric"
        m_col = spec["metric"]
        if m_col not in col_lookup:
            raise ValueError(f"Panel {pid}: metric column '{m_col}' not in ES|QL output {list(col_lookup.keys())}")
        vis_cfg = {
            "layerId": layer_id,
            "layerType": "data",
            "metricAccessor": col_id_by_name[m_col],
            "subtitle": spec.get("subtitle", ""),
        }
    else:
        raise ValueError(f"Unknown panel kind: {kind}")

    layer_obj = {
        "query": {"esql": esql},
        "columns": lens_cols,
    }
    if spec.get("time_field", True):
        layer_obj["timeField"] = "@timestamp"

    return {
        "type": "lens",
        "panelIndex": pid,
        "gridData": {"x": spec["x_pos"], "y": spec["y_pos"], "w": spec["w"], "h": spec["h"], "i": pid},
        "embeddableConfig": {
            "title": spec["title"],
            "enhancements": {},
            "attributes": {
                "title": spec["title"],
                "visualizationType": viz_type,
                "state": {
                    "visualization": vis_cfg,
                    "query": {"esql": esql},
                    "filters": [],
                    "datasourceStates": {
                        "textBased": {
                            "layers": {
                                layer_id: layer_obj
                            }
                        }
                    },
                    "internalReferences": [],
                    "adHocDataViews": {},
                },
                "references": [],
            },
        },
    }


DASHBOARDS = [
    # =========================================================================
    # 01 — RESUMEN EJECUTIVO Y GUÍA DE DEFENSA
    # =========================================================================
    {
        "id": "a2-dashboard-general",
        "title": "01 — [A2] Resumen Ejecutivo y Guía de Defensa",
        "description": "Visión unificada de la captura de 29 h (SG2218 Port Mirroring p2 -> a2-capture), volumen real ISP, inventario y protocolos.",
        "timeFrom": CAPTURE_FROM,
        "timeTo": CAPTURE_TO,
        "banner_h": 6,
        "bullets": [
            "Captura continua de **29 h** (`2026-12-06 15:58 UTC` → `2026-12-07 21:00 UTC`) por **Port Mirroring** en `SG2218` puerto 2 (`0` drops kernel Zeek, `0.012 %` tcpdump).",
            "Separando `network.direction` aislamos **257.20 GB** (`19.69 Mbps`) de tráfico real en la fibra O2 frente a **253.81 GB** (`19.45 Mbps`) del contador físico ER605 WAN1 (**98.7 % de concordancia**).",
            "`nvr-agentdvr` (`172.03 GB ↑`) explica el **91.4 %** de la subida `outbound`; `tv-living-room` (`30.16 GB`) corresponde a **`29.89 GB ↓` de descarga** y solo `0.27 GB ↑`.",
        ],
        "panels": [
            {
                "id": "gen-kpi-inet", "kind": "metric",
                "x_pos": 0, "y_pos": 6, "w": 12, "h": 6,
                "title": "Tráfico Real Internet (GB)",
                "metric": "internet_gb",
                "subtitle": "outbound + inbound (ER605: 253.81 GB)",
                "esql": 'FROM logs-zeek.connection-home\n| WHERE network.direction IN ("outbound", "inbound")\n| STATS internet_gb = ROUND(SUM(COALESCE(source.bytes,0)+COALESCE(destination.bytes,0))/1e9, 2)',
            },
            {
                "id": "gen-kpi-isp-mbps", "kind": "metric",
                "x_pos": 12, "y_pos": 6, "w": 12, "h": 6,
                "title": "Media Real Enlace ISP (Mbit/s)",
                "metric": "media_isp_mbps",
                "subtitle": "Sobre fibra O2 de 1 Gbps (1.97 % uso)",
                "esql": 'FROM logs-zeek.connection-home\n| WHERE network.direction IN ("outbound", "inbound")\n| STATS b = SUM(COALESCE(source.bytes,0)+COALESCE(destination.bytes,0))\n| EVAL media_isp_mbps = ROUND(b * 8.0 / (1742 * 60) / 1e6, 2)\n| KEEP media_isp_mbps',
            },
            {
                "id": "gen-kpi-p95", "kind": "metric",
                "x_pos": 24, "y_pos": 6, "w": 12, "h": 6,
                "title": "p95 Port Mirror home-traffic (Mbit/s)",
                "metric": "p95_mbps",
                "subtitle": "Media bruta mirror: 42.27 Mbit/s",
                "esql": 'FROM home-traffic\n| EVAL mbps = bytes * 8.0 / 60.0 / 1e6\n| STATS p95_mbps = ROUND(PERCENTILE(mbps, 95), 2)',
            },
            {
                "id": "gen-kpi-devices", "kind": "metric",
                "x_pos": 36, "y_pos": 6, "w": 12, "h": 6,
                "title": "Dispositivos en Inventario (home-devices)",
                "metric": "dispositivos",
                "subtitle": "98 MACs locales únicas (0 sin mapear)",
                "time_field": False,
                "esql": 'FROM home-devices\n| STATS dispositivos = COUNT(*)',
            },
            {
                "id": "gen-ts-mbps", "kind": "xy", "series": "area",
                "x_pos": 0, "y_pos": 12, "w": 48, "h": 11,
                "title": "Evolución del Tráfico por Minuto — Contador Real NIC (home-traffic, Mbit/s)",
                "x": "@timestamp", "y": "mbps",
                "esql": 'FROM home-traffic\n| EVAL mbps = ROUND(bytes * 8.0 / 60.0 / 1e6, 2)\n| KEEP @timestamp, mbps\n| SORT @timestamp ASC\n| LIMIT 2000',
            },
            {
                "id": "gen-dir-tbl", "kind": "table",
                "x_pos": 0, "y_pos": 23, "w": 24, "h": 10,
                "title": "LAN / Inter-VLAN vs Internet (network.direction)",
                "esql": 'FROM logs-zeek.connection-home\n| EVAL direccion = COALESCE(network.direction, "unknown")\n| STATS conexiones = COUNT(*),\n        subida_gb = ROUND(SUM(COALESCE(source.bytes,0))/1e9, 2),\n        bajada_gb = ROUND(SUM(COALESCE(destination.bytes,0))/1e9, 2),\n        total_gb = ROUND(SUM(COALESCE(source.bytes,0)+COALESCE(destination.bytes,0))/1e9, 2)\n  BY direccion\n| SORT total_gb DESC',
            },
            {
                "id": "gen-top-out", "kind": "table",
                "x_pos": 24, "y_pos": 23, "w": 24, "h": 10,
                "title": "Top 12 Dispositivos hacia Internet — Subida (↑) vs Bajada (↓)",
                "esql": 'FROM logs-zeek.connection-home\n| WHERE network.direction == "outbound"\n| STATS conexiones = COUNT(*),\n        subida_gb = ROUND(SUM(COALESCE(source.bytes,0))/1e9, 2),\n        bajada_gb = ROUND(SUM(COALESCE(destination.bytes,0))/1e9, 2),\n        total_gb = ROUND(SUM(COALESCE(source.bytes,0)+COALESCE(destination.bytes,0))/1e9, 2)\n  BY source.ip\n| LOOKUP JOIN home-devices ON source.ip\n| EVAL dispositivo = COALESCE(device.name, TO_STRING(source.ip)),\n       tipo = COALESCE(device.type, "unmapped")\n| KEEP dispositivo, tipo, source.ip, conexiones, subida_gb, bajada_gb, total_gb\n| SORT total_gb DESC\n| LIMIT 12',
            },
            {
                "id": "gen-proto", "kind": "xy", "series": "bar_horizontal",
                "x_pos": 0, "y_pos": 33, "w": 16, "h": 10,
                "title": "Protocolos de Aplicación (network.protocol)",
                "x": "proto", "y": "conexiones",
                "esql": 'FROM logs-zeek.connection-home\n| EVAL proto = COALESCE(network.protocol, network.transport, "unknown")\n| STATS conexiones = COUNT(*) BY proto\n| SORT conexiones DESC\n| LIMIT 12',
            },
            {
                "id": "gen-geo", "kind": "xy", "series": "bar_horizontal",
                "x_pos": 16, "y_pos": 33, "w": 16, "h": 10,
                "title": "Países Destino (GeoIP Suricata)",
                "x": "country", "y": "flujos",
                "esql": 'FROM logs-suricata.eve-home\n| WHERE destination.geo.country_name IS NOT NULL\n| STATS flujos = COUNT(*) BY country = destination.geo.country_name\n| SORT flujos DESC\n| LIMIT 12',
            },
            {
                "id": "gen-datasets", "kind": "table",
                "x_pos": 32, "y_pos": 33, "w": 16, "h": 10,
                "title": "Documentos Ingestados por Dataset (logs-*-home)",
                "esql": 'FROM logs-*-home\n| STATS documentos = COUNT(*) BY dataset = data_stream.dataset\n| SORT documentos DESC\n| LIMIT 25',
            },
        ],
    },

    # =========================================================================
    # 02 — PARTE 7: CAPACIDAD, p95 Y COMPARATIVA ZEEK
    # =========================================================================
    {
        "id": "a2-dashboard-capacity",
        "title": "02 — [A2] Parte 7: Capacidad, p95 y Comparativa Zeek (NM)",
        "description": "Dimensionamiento de enlace (Parte 7 NM / Q6): home-traffic vs Zeek por minuto, volumen horario, y aislamiento de RTMP :1935.",
        "timeFrom": CAPTURE_FROM,
        "timeTo": CAPTURE_TO,
        "banner_h": 6,
        "bullets": [
            "**Q6.2:** `home-traffic` mide bytes físicos/min (`avg = 42.27`, **`p95 = 60.55`**, `pico = 272.21 Mbps`). Zeek acumula sesiones de 29 h al cerrarse y genera un **pico irreal de 57.3 Gbps** y `p95 = 14.45 Mbps`.",
            "**Q6.3–6.4:** En 29 h, la red supera el `p95` (`60.55 Mbps`) **~87 minutos** (`5 %` de `1,742 min`). El enlace O2 de **1 Gbps** (speedtest cableado `392.5 / 380.0 Mbps`) va sobrado (**1.97 %** de uso medio ISP).",
            "**Asimetría:** Aislando el flujo continuo **RTMP `:1935`** de `nvr-agentdvr` (`171.96 GB ↑`), el resto del hogar recupera el ratio doméstico normal de descarga **1 : 3.54** (`16.18 GB ↑` vs `57.23 GB ↓`).",
        ],
        "panels": [
            {
                "id": "p7-summary", "kind": "table",
                "x_pos": 0, "y_pos": 6, "w": 24, "h": 7,
                "title": "Capacidad Real (home-traffic, NIC bytes/min — USAR PARA p95)",
                "esql": 'FROM home-traffic\n| EVAL mbps = bytes * 8.0 / 60.0 / 1e6\n| STATS minutos = COUNT(*),\n        media_mbps = ROUND(AVG(mbps), 2),\n        p95_mbps = ROUND(PERCENTILE(mbps, 95), 2),\n        pico_mbps = ROUND(MAX(mbps), 2),\n        total_gb = ROUND(SUM(bytes) / 1e9, 2)',
            },
            {
                "id": "p7-zeek-summary", "kind": "table",
                "x_pos": 24, "y_pos": 6, "w": 24, "h": 7,
                "title": "Estimación Zeek (Q6.2 — Por qué NO usar para p95 ni pico)",
                "esql": 'FROM logs-zeek.connection-home\n| EVAL b = COALESCE(source.bytes, 0) + COALESCE(destination.bytes, 0)\n| STATS bytes = SUM(b) BY minute = BUCKET(@timestamp, 1 minute)\n| EVAL mbps = bytes * 8.0 / 60.0 / 1e6\n| STATS minutos = COUNT(*),\n        media_mbps = ROUND(AVG(mbps), 2),\n        p95_mbps = ROUND(PERCENTILE(mbps, 95), 2),\n        pico_mbps = ROUND(MAX(mbps), 2)',
            },
            {
                "id": "p7-mbps-timeline", "kind": "xy", "series": "area",
                "x_pos": 0, "y_pos": 13, "w": 48, "h": 12,
                "title": "Serie Temporal Real por Minuto (home-traffic, Mbit/s)",
                "x": "@timestamp", "y": "mbps",
                "esql": 'FROM home-traffic\n| EVAL mbps = ROUND(bytes * 8.0 / 60.0 / 1e6, 2)\n| KEEP @timestamp, mbps\n| SORT @timestamp ASC\n| LIMIT 2000',
            },
            {
                "id": "p7-hourly-gb", "kind": "xy", "series": "bar_stacked",
                "x_pos": 0, "y_pos": 25, "w": 24, "h": 11,
                "title": "Volumen Horario del Hogar (home-traffic, GB/h)",
                "x": "hora", "y": "gb",
                "esql": 'FROM home-traffic\n| STATS gb = ROUND(SUM(bytes) / 1e9, 2) BY hora = BUCKET(@timestamp, 1 hour)\n| SORT hora ASC',
            },
            {
                "id": "p7-top-minutes", "kind": "table",
                "x_pos": 24, "y_pos": 25, "w": 24, "h": 11,
                "title": "Top 10 Minutos de Mayor Carga (home-traffic, Mbit/s)",
                "esql": 'FROM home-traffic\n| EVAL mbps = ROUND(bytes * 8.0 / 60.0 / 1e6, 2),\n       mb = ROUND(bytes / 1e6, 1)\n| SORT mbps DESC\n| KEEP @timestamp, mbps, mb\n| LIMIT 10',
            },
            {
                "id": "p7-rtmp-split", "kind": "table",
                "x_pos": 0, "y_pos": 36, "w": 24, "h": 10,
                "title": "Asimetría outbound: Flujo RTMP :1935 vs Resto del Hogar",
                "esql": 'FROM logs-zeek.connection-home\n| WHERE network.direction == "outbound"\n| EVAL categoria = CASE(destination.port == 1935, "RTMP :1935 (nvr-agentdvr -> AWS FR)", "Resto de tráfico Internet (sin :1935)")\n| STATS conexiones = COUNT(*),\n        subida_gb = ROUND(SUM(COALESCE(source.bytes,0))/1e9, 2),\n        bajada_gb = ROUND(SUM(COALESCE(destination.bytes,0))/1e9, 2),\n        total_gb = ROUND(SUM(COALESCE(source.bytes,0)+COALESCE(destination.bytes,0))/1e9, 2)\n  BY categoria\n| SORT subida_gb DESC',
            },
            {
                "id": "p7-dir-split", "kind": "table",
                "x_pos": 24, "y_pos": 36, "w": 24, "h": 10,
                "title": "Tráfico por Dirección (internal vs outbound vs inbound)",
                "esql": 'FROM logs-zeek.connection-home\n| EVAL direccion = COALESCE(network.direction, "unknown")\n| STATS conexiones = COUNT(*),\n        subida_gb = ROUND(SUM(COALESCE(source.bytes,0))/1e9, 2),\n        bajada_gb = ROUND(SUM(COALESCE(destination.bytes,0))/1e9, 2),\n        total_gb = ROUND(SUM(COALESCE(source.bytes,0)+COALESCE(destination.bytes,0))/1e9, 2)\n  BY direccion\n| SORT total_gb DESC',
            },
        ],
    },

    # =========================================================================
    # 03 — PARTE 8: INVENTARIO, DISPOSITIVOS Y ENRIQUECIMIENTO
    # =========================================================================
    {
        "id": "a2-dashboard-devices",
        "title": "03 — [A2] Parte 8: Inventario, Dispositivos y Enriquecimiento (NM)",
        "description": "Enriquecimiento con LOOKUP JOIN home-devices (99 entradas / 98 MACs), actividad nocturna y análisis de null / MAC compartida.",
        "timeFrom": CAPTURE_FROM,
        "timeTo": CAPTURE_TO,
        "banner_h": 6,
        "bullets": [
            "**Q7.1–7.2:** `home-devices` mapea **98 MACs únicas en 99 filas**. Un `JOIN` por `device.mac` **duplica filas (`48,035 → 96,070`)** cuando hay MAC virtual compartida (`wg-gateway` + `zaragoza-vpn-client`).",
            "**Q7.3:** `device.name IS NULL` (`10.53 GB`) agrupa entradas externas `inbound` (`88.6.89.168` WireGuard `9.82 GB`, Cloudflare `~355 MB`), `10.15.15.33` (cliente VPN omitido) y enlaces IPv6 `fe80::`.",
            "**Cobertura 100 %:** La auditoría de MACs locales sin inventariar devuelve exactamente **0 filas** (`0` dispositivos desconocidos).",
        ],
        "panels": [
            {
                "id": "p8-dev-bar", "kind": "xy", "series": "bar_horizontal",
                "x_pos": 0, "y_pos": 6, "w": 24, "h": 11,
                "title": "Top 15 Dispositivos por Tráfico Total LAN+WAN (GB)",
                "x": "dispositivo", "y": "total_gb",
                "esql": 'FROM logs-zeek.connection-home\n| STATS b = SUM(COALESCE(source.bytes,0)+COALESCE(destination.bytes,0)) BY source.ip\n| LOOKUP JOIN home-devices ON source.ip\n| EVAL dispositivo = COALESCE(device.name, TO_STRING(source.ip)),\n       total_gb = ROUND(b / 1e9, 2)\n| STATS total_gb = ROUND(SUM(total_gb), 2) BY dispositivo\n| SORT total_gb DESC\n| LIMIT 15',
            },
            {
                "id": "p8-type-bar", "kind": "xy", "series": "bar_horizontal",
                "x_pos": 24, "y_pos": 6, "w": 24, "h": 11,
                "title": "Tráfico Total por Tipo de Dispositivo (device.type, GB)",
                "x": "tipo", "y": "total_gb",
                "esql": 'FROM logs-zeek.connection-home\n| STATS conns = COUNT(*), b = SUM(COALESCE(source.bytes,0)+COALESCE(destination.bytes,0)) BY source.ip\n| LOOKUP JOIN home-devices ON source.ip\n| EVAL tipo = COALESCE(device.type, "externo_o_null")\n| STATS total_gb = ROUND(SUM(b) / 1e9, 2) BY tipo\n| SORT total_gb DESC',
            },
            {
                "id": "p8-dev-table", "kind": "table",
                "x_pos": 0, "y_pos": 17, "w": 48, "h": 12,
                "title": "Detalle Completo por Dispositivo (LAN+WAN vs Internet, Subida ↑ / Bajada ↓)",
                "page_size": 20,
                "esql": 'FROM logs-zeek.connection-home\n| STATS conexiones = COUNT(*),\n        up_b = SUM(COALESCE(source.bytes,0)),\n        down_b = SUM(COALESCE(destination.bytes,0))\n  BY source.ip, network.direction\n| EVAL inet_b = CASE(network.direction IN ("outbound","inbound"), up_b + down_b, 0)\n| STATS conexiones = SUM(conexiones), up_b = SUM(up_b), down_b = SUM(down_b), inet_b = SUM(inet_b) BY source.ip\n| LOOKUP JOIN home-devices ON source.ip\n| EVAL dispositivo = COALESCE(device.name, TO_STRING(source.ip)),\n       tipo = COALESCE(device.type, "externo_o_null"),\n       subida_gb = ROUND(up_b / 1e9, 2),\n       bajada_gb = ROUND(down_b / 1e9, 2),\n       total_gb = ROUND((up_b + down_b) / 1e9, 2),\n       internet_gb = ROUND(inet_b / 1e9, 2)\n| KEEP dispositivo, tipo, source.ip, conexiones, subida_gb, bajada_gb, total_gb, internet_gb\n| SORT total_gb DESC\n| LIMIT 50',
            },
            {
                "id": "p8-night", "kind": "table",
                "x_pos": 0, "y_pos": 29, "w": 24, "h": 11,
                "title": "Actividad Nocturna (00:00–05:59 UTC / 01:00–06:59 España)",
                "esql": 'FROM logs-zeek.connection-home\n| WHERE DATE_EXTRACT("HOUR_OF_DAY", @timestamp) < 6\n| STATS conexiones = COUNT(*), b = SUM(COALESCE(source.bytes,0)+COALESCE(destination.bytes,0)) BY source.ip\n| LOOKUP JOIN home-devices ON source.ip\n| EVAL dispositivo = COALESCE(device.name, CONCAT("externo_null (", TO_STRING(source.ip), ")")),\n       tipo = COALESCE(device.type, "null")\n| STATS conexiones = SUM(conexiones), total_mb = ROUND(SUM(b)/1e6, 1) BY dispositivo, tipo\n| SORT total_mb DESC\n| LIMIT 20',
            },
            {
                "id": "p8-null-explain", "kind": "table",
                "x_pos": 24, "y_pos": 29, "w": 24, "h": 11,
                "title": "Validación Q7.3 — Qué hay en device.name IS NULL",
                "esql": 'FROM logs-zeek.connection-home\n| STATS conexiones = COUNT(*), total_mb = ROUND(SUM(COALESCE(source.bytes,0)+COALESCE(destination.bytes,0))/1e6, 2) BY network.direction, source.ip\n| LOOKUP JOIN home-devices ON source.ip\n| WHERE device.name IS NULL\n| KEEP network.direction, source.ip, conexiones, total_mb\n| SORT total_mb DESC\n| LIMIT 15',
            },
            {
                "id": "p8-unknown", "kind": "table",
                "x_pos": 0, "y_pos": 40, "w": 24, "h": 10,
                "title": "Auditoría MAC: Sin Inventariar (Debe mostrar 0 filas)",
                "esql": 'FROM logs-zeek.connection-home\n| WHERE source.mac IS NOT NULL\n| STATS first_seen = MIN(@timestamp), conexiones = COUNT(*) BY source.mac\n| EVAL device.mac = source.mac\n| LOOKUP JOIN home-devices ON device.mac\n| WHERE device.name IS NULL\n| KEEP source.mac, first_seen, conexiones',
            },
            {
                "id": "p8-tls-top", "kind": "table",
                "x_pos": 24, "y_pos": 40, "w": 24, "h": 10,
                "title": "Top 25 Destinos TLS Reales (SNI no nulo) por Dispositivo",
                "esql": 'FROM logs-zeek.ssl-home\n| WHERE zeek.ssl.server.name IS NOT NULL\n| STATS sesiones = COUNT(*) BY source.ip, sni = zeek.ssl.server.name\n| LOOKUP JOIN home-devices ON source.ip\n| EVAL dispositivo = COALESCE(device.name, TO_STRING(source.ip))\n| KEEP dispositivo, sni, sesiones\n| SORT sesiones DESC\n| LIMIT 25',
            },
        ],
    },

    # =========================================================================
    # 04 — AUDITORÍA IoT Y DISPOSITIVOS INTELIGENTES
    # =========================================================================
    {
        "id": "a2-dashboard-iot",
        "title": "04 — [A2] Auditoría IoT y Dispositivos Inteligentes (45 equipos)",
        "description": "Auditoría específica de los 45 dispositivos IoT (VLAN 105 + satélites audio): destinos externos por país, bypass DNS a 1.1.1.1 y broadcasts UDP/6667.",
        "timeFrom": CAPTURE_FROM,
        "timeTo": CAPTURE_TO,
        "banner_h": 6,
        "bullets": [
            "**Cero conexiones a China** en los 45 dispositivos IoT (`10,048` conexiones / `577 MB`). Tuya/LifeAIoT conectan a **AWS Alemania** (`:8886/:8883/:443`), `tapo-led-strip-1` (`.47`) a AWS Irlanda + Home Assistant (`TCP/80`).",
            "`voice-assistant-1..5` (`.90–.94`) operan **100 % en local** contra `music-assistant:8097` (`202.2 MB` en `.93`), sin nube externa.",
            "**Riesgos detectados:** **22 IoT** saltan `dns-pihole` haciendo bypass a `1.1.1.1:53`, **26** emiten broadcast `UDP/6667` (`207.26 MB`), y `smart-appliance-1` / `weather-station` transmiten en **HTTP claro (`:80`)**.",
        ],
        "panels": [
            {
                "id": "iot-countries", "kind": "xy", "series": "bar_horizontal",
                "x_pos": 0, "y_pos": 6, "w": 18, "h": 11,
                "title": "Países Destino del Tráfico IoT Externo (Cero China)",
                "x": "pais", "y": "total_mb",
                "esql": 'FROM logs-zeek.connection-home\n| WHERE network.direction == "outbound"\n| STATS conns = COUNT(*), b = SUM(COALESCE(source.bytes,0)+COALESCE(destination.bytes,0)) BY source.ip, pais = COALESCE(destination.geo.country_name, "Sin GeoIP")\n| LOOKUP JOIN home-devices ON source.ip\n| WHERE device.type == "iot"\n| STATS total_mb = ROUND(SUM(b)/1e6, 2) BY pais\n| SORT total_mb DESC',
            },
            {
                "id": "iot-top-dev", "kind": "table",
                "x_pos": 18, "y_pos": 6, "w": 30, "h": 11,
                "title": "Top Dispositivos IoT por Volumen Total (LAN + Internet, MB)",
                "page_size": 15,
                "esql": 'FROM logs-zeek.connection-home\n| STATS conexiones = COUNT(*),\n        subida_mb = ROUND(SUM(COALESCE(source.bytes,0))/1e6, 2),\n        bajada_mb = ROUND(SUM(COALESCE(destination.bytes,0))/1e6, 2),\n        total_mb = ROUND(SUM(COALESCE(source.bytes,0)+COALESCE(destination.bytes,0))/1e6, 2),\n        destinos_unicos = COUNT_DISTINCT(destination.ip)\n  BY source.ip\n| LOOKUP JOIN home-devices ON source.ip\n| WHERE device.type == "iot"\n| KEEP device.name, source.ip, conexiones, subida_mb, bajada_mb, total_mb, destinos_unicos\n| SORT total_mb DESC\n| LIMIT 45',
            },
            {
                "id": "iot-ext-flows", "kind": "table",
                "x_pos": 0, "y_pos": 17, "w": 48, "h": 12,
                "title": "Conexiones Externas IoT (Dispositivo -> IP Destino, Puerto, País y MB)",
                "page_size": 20,
                "esql": 'FROM logs-zeek.connection-home\n| WHERE network.direction == "outbound"\n| STATS conexiones = COUNT(*),\n        subida_mb = ROUND(SUM(COALESCE(source.bytes,0))/1e6, 2),\n        bajada_mb = ROUND(SUM(COALESCE(destination.bytes,0))/1e6, 2),\n        total_mb = ROUND(SUM(COALESCE(source.bytes,0)+COALESCE(destination.bytes,0))/1e6, 2)\n  BY source.ip, destination.ip, destination.port, pais = COALESCE(destination.geo.country_name, "Sin GeoIP")\n| LOOKUP JOIN home-devices ON source.ip\n| WHERE device.type == "iot"\n| KEEP device.name, source.ip, destination.ip, destination.port, pais, conexiones, subida_mb, bajada_mb, total_mb\n| SORT total_mb DESC\n| LIMIT 50',
            },
            {
                "id": "iot-dns-bypass", "kind": "table",
                "x_pos": 0, "y_pos": 29, "w": 24, "h": 11,
                "title": "Bypass DNS de dns-pihole por IoT (Directo a 1.1.1.1 / 8.8.8.8)",
                "esql": 'FROM logs-zeek.connection-home\n| WHERE destination.port IN (53, 853) AND TO_STRING(destination.ip) IN ("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4")\n| STATS conexiones = COUNT(*) BY source.ip, resolver = destination.ip, puerto = destination.port\n| LOOKUP JOIN home-devices ON source.ip\n| WHERE device.type == "iot"\n| KEEP device.name, source.ip, resolver, puerto, conexiones\n| SORT conexiones DESC\n| LIMIT 30',
            },
            {
                "id": "iot-udp-6667", "kind": "table",
                "x_pos": 24, "y_pos": 29, "w": 24, "h": 11,
                "title": "Broadcast Local IoT (UDP/6667 Tuya Discovery)",
                "esql": 'FROM logs-zeek.connection-home\n| WHERE destination.port == 6667\n| STATS paquetes_flujo = COUNT(*), total_mb = ROUND(SUM(COALESCE(source.bytes,0)+COALESCE(destination.bytes,0))/1e6, 2) BY source.ip, destination.ip\n| LOOKUP JOIN home-devices ON source.ip\n| WHERE device.type == "iot"\n| KEEP device.name, source.ip, destination.ip, paquetes_flujo, total_mb\n| SORT total_mb DESC\n| LIMIT 30',
            },
        ],
    },

    # =========================================================================
    # 05 — SEGURIDAD, DNS, SURICATA Y REGLAS DE ALERTA (NS + §11)
    # =========================================================================
    {
        "id": "a2-dashboard-security",
        "title": "05 — [A2] Seguridad, DNS, Suricata y Reglas de Alerta (NS + §11)",
        "description": "Tráfico en texto claro (RTMP :1935, HTTP :80), alertas Suricata, evasión de Pi-hole, errores DNS e historial fired -> recovered en lab-alerts.",
        "timeFrom": CAPTURE_FROM,
        "timeTo": "now",
        "banner_h": 6,
        "bullets": [
            "**Reglas de Alerta §11 (`lab-alerts`):** Ventana extendida hasta `now` para mostrar las transiciones **`fired → recovered`** de `home-unknown-device` y `home-night-traffic` (ambas deshabilitadas tras la verificación).",
            "**Tráfico en claro:** `nvr-agentdvr → 35.55.22.43:1935` (**171.96 GB** RTMP sin TLS), más peticiones HTTP `:80` de `smart-appliance-1`, `weather-station` e impresora.",
            "**Suricata y DNS:** Filtrado el ruido ×2 de `SURICATA STREAM` (`99.97 %`), quedan firmas `ET INFO` / `ET SCAN DShield` y falso positivo de Delivery Optimization (`85.208.10.203`). Visible también la evasión a `1.1.1.1:53/853` saltando `dns-pihole` (`10.11.11.3`).",
        ],
        "panels": [
            {
                "id": "sec-lab-alerts", "kind": "table",
                "x_pos": 0, "y_pos": 6, "w": 48, "h": 9,
                "title": "Evidencia de Reglas de Alerta §11 (lab-alerts: fired -> recovered)",
                "page_size": 20,
                "esql": 'FROM lab-alerts\n| WHERE rule.name LIKE "home-*"\n| KEEP @timestamp, event.action, rule.name, alert.severity, alert.value, message\n| SORT @timestamp DESC\n| LIMIT 20',
            },
            {
                "id": "sec-suricata", "kind": "table",
                "x_pos": 0, "y_pos": 15, "w": 24, "h": 11,
                "title": "Top 25 Alertas de Suricata por Firma y Categoría",
                "esql": 'FROM logs-suricata.eve-home\n| WHERE event.kind == "alert"\n| STATS alertas = COUNT(*) BY firma = rule.name, categoria = rule.category\n| SORT alertas DESC\n| LIMIT 25',
            },
            {
                "id": "sec-cleartext", "kind": "table",
                "x_pos": 24, "y_pos": 15, "w": 24, "h": 11,
                "title": "Tráfico Externo Sin Cifrar (RTMP :1935, HTTP :80, FTP :21)",
                "esql": 'FROM logs-zeek.connection-home\n| WHERE network.direction == "outbound" AND destination.port IN (1935, 80, 21)\n| STATS conexiones = COUNT(*),\n        subida_mb = ROUND(SUM(COALESCE(source.bytes,0))/1e6, 2),\n        bajada_mb = ROUND(SUM(COALESCE(destination.bytes,0))/1e6, 2)\n  BY source.ip, destination.ip, destination.port, pais = COALESCE(destination.geo.country_name, "Sin GeoIP")\n| LOOKUP JOIN home-devices ON source.ip\n| EVAL dispositivo = COALESCE(device.name, TO_STRING(source.ip))\n| KEEP dispositivo, destination.ip, destination.port, pais, conexiones, subida_mb, bajada_mb\n| SORT subida_mb DESC\n| LIMIT 25',
            },
            {
                "id": "sec-dns-top", "kind": "table",
                "x_pos": 0, "y_pos": 26, "w": 24, "h": 11,
                "title": "Top 25 Dominios DNS Externos (Sin mDNS .local ni .arpa)",
                "esql": 'FROM logs-zeek.dns-home\n| WHERE dns.question.name IS NOT NULL AND NOT dns.question.name LIKE "%.local" AND NOT dns.question.name LIKE "%.arpa"\n| STATS consultas = COUNT(*), clientes_unicos = COUNT_DISTINCT(source.ip) BY dominio = dns.question.name\n| SORT consultas DESC\n| LIMIT 25',
            },
            {
                "id": "sec-dns-err", "kind": "table",
                "x_pos": 24, "y_pos": 26, "w": 24, "h": 11,
                "title": "Errores DNS Reales (NXDOMAIN / SERVFAIL, sin nulos)",
                "esql": 'FROM logs-zeek.dns-home\n| WHERE dns.question.name IS NOT NULL AND dns.response_code IS NOT NULL AND dns.response_code != "NOERROR"\n| STATS consultas = COUNT(*) BY dominio = dns.question.name, codigo = dns.response_code\n| SORT consultas DESC\n| LIMIT 25',
            },
            {
                "id": "sec-dns-bypass", "kind": "table",
                "x_pos": 0, "y_pos": 37, "w": 24, "h": 10,
                "title": "Evasión DNS de dns-pihole (Todos los Equipos -> 1.1.1.1 / 1.0.0.1 / 8.8.8.8)",
                "esql": 'FROM logs-zeek.connection-home\n| WHERE destination.port IN (53, 853) AND TO_STRING(destination.ip) IN ("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4")\n| STATS conexiones = COUNT(*) BY source.ip, resolver = destination.ip, puerto = destination.port\n| LOOKUP JOIN home-devices ON source.ip\n| EVAL dispositivo = COALESCE(device.name, TO_STRING(source.ip)),\n       tipo = COALESCE(device.type, "null")\n| KEEP dispositivo, tipo, resolver, puerto, conexiones\n| SORT conexiones DESC\n| LIMIT 25',
            },
            {
                "id": "sec-weird", "kind": "table",
                "x_pos": 24, "y_pos": 37, "w": 24, "h": 10,
                "title": "Anomalías Zeek (weird.log) — Top 20",
                "esql": 'FROM logs-zeek.weird-home\n| WHERE zeek.weird.name IS NOT NULL\n| STATS eventos = COUNT(*) BY anomalia = zeek.weird.name\n| SORT eventos DESC\n| LIMIT 20',
            },
        ],
    },
]


def main() -> int:
    errors = 0
    for db in DASHBOARDS:
        did = db["id"]
        print(f"\n=== Building {did}: {db['title']} ===")
        panels = [
            make_markdown_panel(
                panel_id=f"{did}-banner",
                x=0, y=0, w=48, h=db["banner_h"],
                title=f"Guía — {db['title']}",
                markdown=nav_banner(did, db["title"], db["bullets"]),
            )
        ]

        for pspec in db["panels"]:
            cols, nrows, elapsed, err = run_and_inspect_esql(pspec["esql"])
            if err:
                print(f"  [FAIL] {pspec['id']}: {err}")
                errors += 1
                continue
            status_tag = "OK"
            if pspec["id"] == "p8-unknown" and nrows != 0:
                status_tag = f"WARN (expected 0 rows, got {nrows})"
            elif pspec["id"] != "p8-unknown" and nrows == 0:
                status_tag = "WARN (0 rows!)"
                errors += 1
            print(f"  [{status_tag}] {pspec['id']:18s} | {elapsed:5.2f}s | {nrows:4d} rows | cols={[c['name'] for c in cols]}")
            panels.append(make_lens_panel(pspec, cols))

        payload = {
            "attributes": {
                "title": db["title"],
                "description": db["description"],
                "hits": 0,
                "version": 1,
                "timeRestore": True,
                "timeFrom": db["timeFrom"],
                "timeTo": db["timeTo"],
                "refreshInterval": {"pause": True, "value": 0},
                "optionsJSON": json.dumps({
                    "useMargins": True,
                    "syncColors": False,
                    "syncCursor": True,
                    "syncTooltips": False,
                    "hidePanelTitles": False,
                }),
                "panelsJSON": json.dumps(panels),
                "kibanaSavedObjectMeta": {
                    "searchSourceJSON": json.dumps({
                        "query": {"language": "kuery", "query": ""},
                        "filter": [],
                    })
                },
            },
            "references": [],
        }

        st, resp = http_json(f"{KB_URL}/api/saved_objects/dashboard/{did}?overwrite=true", method="POST", body=payload)
        if st == 200:
            print(f"  -> Uploaded dashboard/{did} (HTTP 200, {len(panels)} panels)")
        else:
            print(f"  -> ERROR uploading dashboard/{did}: HTTP {st} {resp}")
            errors += 1

    print(f"\nDONE. Errors: {errors}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
