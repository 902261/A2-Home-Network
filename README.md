# Assignment 2 — Your Home Network, Seen from the Wire (NS + NM)

Repositorio de entrega para el **Trabajo 2 (Assignment 2)** en ambas asignaturas, redactado en versión navegable (Markdown) y acompañado de los informes completos en PDF, consultas reproducibles e inventario anonimizado.

> [!IMPORTANT]
> **Privacidad y protección de datos (§13 del enunciado):** Por privacidad doméstica estricta, este repositorio **NO** contiene archivos `.pcap`/`.pcapng`, logs brutos de Zeek/Suricata, `home-logs.zip`, bases de datos `.duckdb`, ejecutables binarios, ni el PDF de consentimiento firmado. Tampoco figuran nombres de personas, SSIDs/APs reales ni historiales personales de navegación o DNS. Los datos brutos y el consentimiento permanecen únicamente en almacenamiento local para la defensa oral en directo.

---

## Entregables y Navegación Rápida

| Bloque | Markdown (lectura directa en GitHub) | PDF (entrega formal) | Artefactos reproducibles |
|---|---|---|---|
| **Seguridad en Redes y Servicios (NS — Partes 1–6)** | [Informe NS (Markdown)](docs/informe-NS.md) | [Informe NS (PDF)](docs/informe-NS.pdf) | [Consultas DuckDB (`home-queries.sql`)](analysis/ns/home-queries.sql) |
| **Gestión de Red (NM — Partes 1–5, 7 y 8)** | [Informe NM (Markdown)](docs/informe-NM.md) | [Informe NM (PDF)](docs/informe-NM.pdf) | [Consultas ES\|QL y Reglas §11](analysis/nm/nm-queries-and-rules.md) \| [Inventario `home-devices.csv`](analysis/nm/home-devices.csv) |
| **Común (Parte 5 y Captura)** | [Mapa de Cobertura (`coverage-map.md`)](docs/coverage-map.md) | — *(incluido como Anexo I en ambos PDF)* | [Registro de Captura (`capture-notes.md`)](docs/capture-notes.md) \| [Script Port Mirroring](scripts/a2-capture.sh) \| [Dashboards Kibana](scripts/setup-a2-dashboards.py) |

---

## Arquitectura de Captura (*Port Mirroring* en Omada + `PROXMOX-LAB`)

Dado que la vivienda cuenta con infraestructura gestionada **TP-Link Omada** en producción con **6 VLANs**, ACLs inter-VLAN y un túnel **WireGuard site-to-site (`10.11.11.4:51821`)**, sustituir el servidor DHCP del router habría roto la segmentación. Siguiendo la **Sección 8.2 del enunciado**, se consolidó temporalmente el switch PoE (`SG2008P`) en cascada al **puerto 16** del switch troncal `SG2218`, activando **Port Mirroring (SPAN `Ingress + Egress`)** de todos sus puertos hacia el **puerto 2**, conectado a la sonda pasiva `a2-capture-probe` (`enp3s0f1` → `vmbr2` → `mirror0`, sin *offloads* LRO/GRO/TSO).

```mermaid
flowchart TD
    ISP["O2 Fibra 1 Gbps Simétrico (solo IPv4)"] --> ER["TP-Link Omada ER605 (Router / DHCP / ACLs)"]
    ER -->|"Enlace Trunk multi-VLAN"| SG1["TP-Link SG2218 (Switch Core - Mirror todos los puertos)"]
    SG1 -->|"Cascada temporal Puerto 16"| SG2["TP-Link SG2008P (Switch PoE)"]
    SG2 --> AP["EAP670 / EAP650 / EAP225 + Cámaras PoE"]
    SG1 --> LAN["PCs, Servidores Homelab, Smart TV, IoT"]
    SG1 -.->|"Port Mirroring (RX+TX) Puerto 2"| VMBR2["PROXMOX-LAB: enp3s0f1 -> vmbr2 (sin IP, promisc)"]
    VMBR2 --> PROBE["VM a2-capture-probe: Zeek 9.0.1 + Suricata 7.0.3 + tcpdump + traffic.csv"]
```

---

## Resumen de Métricas y Hallazgos Verificados

| Indicador | Resultado observado | Contexto / Evidencia |
|---|---|---|
| **Ventana de captura** | **29 h 02 min 23 s** | `2026-12-06 15:58:07 UTC` → `2026-12-07 21:00:30 UTC` |
| **Integridad de captura** | **`552.69 GB`** (`552.77M` paq.) | Descartes `tcpdump`: **`0.012 %`** \| `suricata`: `0.125 %` \| `zeek` kernel drops: **`0`** |
| **Tráfico real ISP (Zeek vs ER605)** | **`257.20 GB`** (`19.69 Mbps`) | Contador físico WAN1 Omada `ER605`: **`253.81 GB`** (`19.45 Mbps`) — **concordancia del `98.7 %`** |
| **Capacidad `home-traffic` (NM P7)** | **`p95 = 60.55 Mbps`** | Media mirror `42.27 Mbps`, pico `272.21 Mbps` (fibra **1 Gbps** al **1.97 %** de uso medio ISP) |
| **Speedtest cableado (NM Q6.4)** | `368/459` → `392.5/380.0 Mbps` | Durante captura (`192.168.0.139`) vs post-captura sin mirror (`a2-elastic-node`); la sonda pasiva no limita el enlace |
| **Inventario y cobertura (NM P8)** | **`99` filas / `98` MACs únicas** | **`0` MACs locales sin mapear** en `logs-zeek.connection-home`; `device.name IS NULL` validado (entrantes + `10.15.15.33` + `fe80::`) |
| **Reglas de alerta §11 (Kibana)** | **2 reglas ES\|QL verificadas** | `home-unknown-device` y `home-night-traffic` probadas (`fired → recovered` en `lab-alerts`) y deshabilitadas al finalizar |
| **Hallazgo crítico NS + Asimetría** | **`171.96 GB` en RTMP `:1935`** | `nvr-agentdvr` (`10.11.11.18 → 35.55.22.43:1935`, sin cifrar) supone el **91.4 %** de toda la subida `outbound`; `tv-living-room` (`30.16 GB`) corresponde a **`29.89 GB ↓` de descarga** y `0.27 GB ↑` |
| **Auditoría IoT (`45` equipos)** | **`0` conexiones a China** | Nubes en AWS Alemania/Irlanda; `voice-assistant-1..5` 100 % locales; `22` equipos IoT evaden `dns-pihole` hacia `1.1.1.1:53`; `26` emiten broadcast `UDP/6667` |

---

## Estructura del Repositorio

```text
.
├── .gitignore
├── README.md
├── analysis/
│   ├── nm/
│   │   ├── home-devices.csv            # Inventario anonimizado (99 filas / 98 MACs locales)
│   │   └── nm-queries-and-rules.md     # Consultas ES|QL (Partes 7 y 8) y reglas de alerta §11
│   └── ns/
│       └── home-queries.sql            # Script SQL reproducido en DuckDB (Parte 6)
├── docs/
│   ├── capture-notes.md                # Registro horario, marcador Extra y speedtests
│   ├── coverage-map.md                 # Mapa completo de cobertura y matriz de visibilidad (Parte 5)
│   ├── informe-NM.md                   # Informe Gestión de Red (Markdown navegable)
│   ├── informe-NM.pdf                  # Informe Gestión de Red (PDF + Anexo I Mapa de Cobertura)
│   ├── informe-NS.md                   # Informe Seguridad en Redes y Servicios (Markdown navegable)
│   └── informe-NS.pdf                  # Informe Seguridad en Redes y Servicios (PDF + Anexo I Mapa de Cobertura)
└── scripts/
    ├── a2-capture.sh                   # Script de captura pasiva Port Mirroring (Zeek, Suricata, tcpdump)
    └── setup-a2-dashboards.py          # Constructor reproducible de los 5 paneles ES|QL en Kibana
```
