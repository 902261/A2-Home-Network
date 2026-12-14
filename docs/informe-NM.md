# Informe de Gestión de Red (NM) — Assignment 2: *Your Home Network, Seen from the Wire*

**Asignatura:** Gestión de Red (NM) — Partes 1–5, 7 y 8  
**Captura analizada:** `capture-20261206-1558` (duración: **29 h 02 min 23 s**)  
**Ventana temporal:** `2026-12-06 15:58:07 UTC` → `2026-12-07 21:00:30 UTC` (`2026-12-06 16:58:07` → `2026-12-07 22:00:30` CET `+01:00`)  
**Plataforma de observabilidad:** Elasticsearch + Kibana propios (`a2-elastic` `10.11.11.205`) — índices `home-traffic`, `home-devices`, `logs-zeek.*-home`, `logs-suricata.eve-home` y `lab-alerts`  
**Consultas y reglas detalladas:** [analysis/nm/nm-queries-and-rules.md](../analysis/nm/nm-queries-and-rules.md) | **Inventario:** [analysis/nm/home-devices.csv](../analysis/nm/home-devices.csv)  
**Privacidad (§13):** Nombres estrictamente por rol/ubicación sin nombres personales ni volcados crudos.

---

## 1. Arquitectura de Red, Captura, Cobertura y Preguntas Comunes (Partes 1–5)

### 1.1 Entorno de red y plan contratado
* **Operador y plan contratado:** **O2** fibra **1 Gbps simétrico** (`1,000 Mbps` bajada / `1,000 Mbps` subida, solo **IPv4 público**, sin IPv6).
* **Topología física y lógica:** Router multi-VLAN `TP-Link Omada ER605` (`192.168.0.1`), switch troncal gestionado `TP-Link SG2218` (`192.168.0.100`), switch PoE en cascada `TP-Link SG2008P` (`192.168.0.145`, puerto 16) y tres APs Omada, con 6 VLANs segmentadas por ACLs: `VLAN 1 Default` (`192.168.0.0/24`), `VLAN 10 Guests` (`10.10.10.0/24`, inactiva), `VLAN 11 Servers / Homelab` (`10.11.11.0/24`), `VLAN 20 Cameras` (`192.168.20.0/24`), `VLAN 30 Web DMZ` (`10.30.30.0/24`) y `VLAN 105 IoT` (`192.168.105.0/24`), además de túnel **WireGuard** en `10.11.11.4:51821` hacia `10.15.15.0/24` (opción DHCP 121 en `VLAN 1`).

### 1.2 Despliegue pasivo y salud de la sonda (`a2-capture-probe`)
Se implementó captura pasiva por **Port Mirroring** de **todos los puertos** del `SG2218` → puerto `2` → `enp3s0f1` (`vmbr2`) en `PROXMOX-LAB` → VM `a2-capture-probe` (`10.11.11.204`, interfaz `mirror0`, sin *offloads* LRO/GRO/TSO y buffers ampliados):
* **Integridad:** `552.69 GB` (`552.77M` paquetes) recibidos; pérdidas de `0.012 %` en `tcpdump`, `0.125 %` en `suricata` y `0` pérdidas de kernel en `zeek` (`capture_loss.log` `0.14 %–0.27 %`).
* **Cobertura detallada (Parte 5):** Véase [docs/coverage-map.md](coverage-map.md) (`99` entradas anonimizadas / `98` MACs únicas locales).

### 1.3 Respuestas a Preguntas Comunes Q1–Q4 (literales del guion)
* **Question 1:** *(1) Sin NAT, en el método gateway solo pasaría la mitad saliente (`dispositivo → servidor`), volviendo la respuesta directa por ARP L2 del router al dispositivo.* *(2) Un equipo con IP fija y gateway en el router evade DHCP, pero con **Port Mirroring** queda igualmente capturado al cruzar `SG2218`.* *(3) Bajo DoH (`:443`), solo vemos IP destino del resolvedor DNS y volumen; los dominios se recuperan por `SNI` (salvo ECH), certificados X.509/OCSP o ASN.* *(4) IPv6 usa Router Advertisements fuera de DHCP (`ip -6 route show default`), pero en nuestra línea O2 no existe IPv6 público (solo `fe80::` link-local).*
* **Question 2:** *(1) Sin filtrar la pata NAT en método gateway cada flujo se duplicaría en Zeek; análogamente, nuestro mirror all-ports duplica paquetes al atravesar múltiples puertos del switch.* *(2) `pcap` guarda un ring buffer de `20×1 GB` recientes para análisis forense de paquete, mientras Zeek guarda las `29 h` íntegras en logs ligeros.*
* **Question 3:** *En método gateway hay que encender el DHCP del router antes de `finish` porque si se corta el NAT/DNS mientras clientes conservan leases del colector quedan sin Internet; en Port Mirroring no hay corte al ser 100 % pasivo.*
* **Question 4:** *(1) Quedan fuera bridges internos Proxmox, tráfico local confinado en `SG2008P`, tráfico remoto no enviado al túnel VPN, 4G/5G y BLE/Zigbee.* *(2) Un switch en el salón espejando su uplink ve equipos de ese switch, nunca móviles conectados directo al Wi-Fi del router.* *(3) Espejar entre ONT y router pierde la atribución por dispositivo porque el NAT ya tradujo todas las IPs privadas a la única IP pública WAN y todas las MACs son la del router.* *(4) Frente al método gateway, Port Mirroring ve mejor IPs estáticas, multi-VLAN e IPv6 sin alterar la red, exigiendo a cambio controlar duplicación y saturación del puerto espejo.*

---

## 2. Informe de Capacidad del Enlace (Parte 7)

### 2.1 Ingesta en `a2-elastic` y resumen global (`home-traffic` vs Zeek)
Los registros Zeek, Suricata (`eve-filtered.json`) y `traffic.csv` se indexaron en `a2-elastic` (`home-traffic`: **`1,742`** documentos de 1 minuto; `logs-zeek.connection-home`: **`1,181,569`** documentos).

Para dimensionar correctamente un enlace WAN de **1 Gbps simétrico**, es esencial comparar los tres indicadores:

| Fuente de medición | Minutos | Media (`Mbps`) | Percentil 95 (`p95`) | Pico (`Mbps`) | Volumen total | Qué incluye exactamente |
|---|---:|---:|---:|---:|---:|---|
| **`home-traffic` (`rx_bytes` mirror)** | `1,742` | `42.27` | **`60.55`** | **`272.21`** | `552.21 GB` | **Todo el espejo L2:** Internet + inter-VLAN cámaras↔NVR + duplicación ×2 en tránsitos multi-puerto. **Referencia temporal real.** |
| **Zeek `logs-zeek.connection-home` (todo)** | `1,743` | `41.54` | `14.45` | `57,337.84` *(artefacto)* | `542.98 GB` | Mismo agregado LAN+WAN, pero distorsionado por volcar flujos largos de 29 h en el minuto inicial. |
| **Zeek puro Internet (`outbound + inbound`)** | `1,742` | **`19.69`** | `~13.9–30` | *(pico durante speedtest)* | **`257.20 GB`** | **Tráfico real que cruza la fibra O2** (`151,963` conexiones). |
| **Plan contratado ISP (O2)** | — | `1,000` | `1,000` | `1,000` | ~`12,900 GB/día` máx. | Utilización media real WAN: **`1.97 %`**. |

### 2.2 Minutos pico y horas de mayor demanda (`home-traffic`)
* **Top 5 minutos más cargados (`home-traffic`):**
  1. `2026-12-06T16:03:06Z` (`17:03+01`): **`272.21 Mbps`** (`2,041.60 MB` en el minuto del speedtest en `192.168.0.139`).
  2. `2026-12-06T17:58:07Z`: `94.91 Mbps` (`711.82 MB`).
  3. `2026-12-06T18:00:07Z`: `90.46 Mbps` (`678.45 MB`).
  4. `2026-12-06T17:59:07Z`: `88.76 Mbps` (`665.71 MB`).
  5. `2026-12-06T16:44:06Z`: `81.01 Mbps` (`607.57 MB`).
* **Top 5 horas de mayor consumo real (`BUCKET(@timestamp, 1 hour)`):**
  1. `2026-12-07 14:00–15:00 UTC` (`15:00–16:00` CET): **`27,101.5 MB` (`60.23 Mbps` medios)**.
  2. `2026-12-07 15:00–16:00 UTC`: **`26,624.1 MB` (`59.16 Mbps`)**.
  3. `2026-12-07 16:00–17:00 UTC`: **`22,886.1 MB` (`50.86 Mbps`)**.
  4. `2026-12-06 16:00–17:00 UTC`: **`22,218.3 MB` (`49.37 Mbps`)**.
  5. `2026-12-06 21:00–22:00 UTC`: **`20,746.2 MB` (`46.10 Mbps`)**.

### 2.3 Desglose por dirección y aislamiento de la anomalía RTMP `:1935`
| Dirección (`network.direction`) | Conexiones | Subida (`source.bytes`) | Bajada (`destination.bytes`) | Total (`GB`) |
|---|---:|---:|---:|---:|
| `internal` (LAN / inter-VLAN) | `1,029,606` | `236.87 GB` | `48.92 GB` | `285.78 GB` |
| `outbound` (hacia Internet) | `150,259` | **`188.14 GB`** | **`58.77 GB`** | `246.90 GB` |
| `inbound` (desde Internet) | `1,704` | `1.95 GB` | `8.34 GB` | `10.29 GB` |
| `outbound` **sin `port 1935` (RTMP)** | `147,403` | **`16.18 GB`** | **`57.23 GB`** | `73.41 GB` |

**Conclusión de asimetría:** A primera vista, la red sube 3.2 veces más de lo que baja (`188.14 GB` vs `58.77 GB`). Aislando el puerto `1935` (`nvr-agentdvr` `10.11.11.18 → 35.55.22.43` AWS Francia, **`171.96 GB`** en una sesión RTMP 24×7), el resto del hogar recupera el ratio doméstico normal de descarga **1 : 3.54** (`16.18 GB` subida vs `57.23 GB` bajada). Top consumidores `outbound`: `nvr-agentdvr` (`176.55 GB`), `tv-living-room` (`30.16 GB`), `tablet-1` (`18.30 GB`), `phone-1` (`5.97 GB`), `tablet-2` (`3.63 GB`), `desktop-pc-1` (`2.07 GB`).

### 2.4 Comparativa de *Speedtests* y Dimensionamiento del Enlace
| Prueba | Nodo / Red | Bajada medida | Subida medida | Contexto |
|---|---|---:|---:|---|
| **Durante captura** (`2026-12-06 17:02+01`) | `desktop-pc-1` (`192.168.0.139`) | **`368 Mbps`** | **`459 Mbps`** | Capturado como pico de 1 min (`272.21 Mbps` promedio/60 s en `home-traffic`). |
| **Post-captura remota cableada** (`2026-12-11 18:41+01`) | `a2-elastic-node` (`10.11.11.205`, cable VLAN 11) | **`392.51 Mbps`** *(1 flujo OVH; `357.09 Mbps` en 4 flujos)* | **`380.00 Mbps`** *(4 flujos Cloudflare)* | Ejecutado remotamente desde la VM cableada en Proxmox (por indisponibilidad física de `desktop-pc-1`). Confirma un techo efectivo hacia nodos europeos de `~380–393 Mbps` bajo carga base/virtualización. |

### 2.5 Validación cruzada con telemetría del controlador Omada SDN *(ground truth sin mirror)*
Se exportaron los informes oficiales de 48 horas del controlador **Omada SDN** (`Omada_Report_Summary`, `_Wired`, `_Wireless` y `_Client&Application`, del `2026-12-06 00:00` al `2026-12-07 23:59` CET) como **fuente independiente (*ground truth*)** para validar nuestras mediciones de Elasticsearch/Zeek:

1. **Concordancia exacta WAN1 (`ER605` físico) frente a Zeek durante las 29 h de captura (`2026-12-06 17:00` → `2026-12-07 21:00` CET):**
   * **Contadores físicos WAN1 del `router-er605`:** **`TX = 188.29 GB`**, **`RX = 65.71 GB`**, **`Total = 253.81 GB`** (**`19.45 Mbps` medios reales**), manteniendo una subida constante de **`5.93–7.75 GB/h`** en las 29 horas (confirmación directa en interfaz WAN del router de la emisión continua RTMP de `nvr-agentdvr`).
   * **Zeek (`logs-zeek.connection-home`, `outbound + inbound`):** **`257.20 GB`** totales (**`19.69 Mbps` medios**; `188.14 GB` subida `outbound`).
   * **Concordancia del `98.7 %`:** la desviación de apenas el `1.3 %` confirma que aislar `network.direction IN ("outbound","inbound")` elimina íntegramente tanto el tráfico inter-VLAN como la duplicación ×2 del *Port Mirroring*. *(En las 48 h completas previas y durante la captura, WAN1 acumuló `605.70 GB` = `500.20 GB` TX / `105.89 GB` RX, observándose una ráfaga de subida previa de `23.4–25.8 GB/h` entre las `02:00` y `13:00` del día 6 antes de iniciar la captura.)*
2. **Salud de electrónica e impacto cero del *Port Mirroring* (todos los puertos):**
   * **Site Health Score:** **`98/100`** (`Device 99`, `WAN 99`, `Client 98`, `Wi-Fi 96`), con **`0` incidentes/alertas** durante las 29 h de captura (solo `1` alerta previa a las `13:00` del día 6).
   * **`router-er605`:** CPU estable en **`1–2 %`** y RAM **`50–51 %`** durante toda la captura (`26–28 %` de CPU solo durante la carga alta matinal previa); salud WAN1 **`10/10`**, latencia WAN habitual **`14–17 ms`** (picos aislados `23–32 ms`).
   * **Switches:** `switch-sg2218` conmutó **`4.16 TB`** en 48 h con solo **`4 %` CPU / `56 %` RAM**; `switch-sg2008p` movió **`343.96 GB`** con **`3 %` CPU / `54 %` RAM** y consumo PoE de **`12–13 W` (`21 %`)**. Esto demuestra cuantitativamente que espejar todos los puertos al puerto 2 **no generó saturación ni estrés en la electrónica**.
3. **Distribución Cableado vs Wi-Fi y rendimiento por AP (48 h Omada):**
   * Sobre un agregado de clientes de **`1.38 TB`**: **`1.32 TB` (`39` clientes cableados)** frente a **`64.15 GB` (`57` clientes inalámbricos: `61.04 GB` [95 %] en `5 GHz` con 12 clientes y `3.11 GB` [5 %] en `2.4 GHz` con 46 clientes —40 de ellos en SSID `IoT`—, y `0` clientes en invitados)**.
   * Carga y reintentos por punto de acceso: `ap-attic` (`41.61 GB`, 65 %, 9 clientes, `5 %` *retry*, `0 %` drops), **`ap-living-room`** (`21.49 GB`, 34 %, **35 clientes**, **`20 %` tasa de reintentos**, `0 %` drops —oportunidad de optimización reequilibrando clientes IoT en 2.4 GHz—) y `ap-storage` (`1.06 GB`, 2 %, 2 clientes, `0 %` *retry*). Tiempo de asociación (*onboarding*): **`323/323` conexiones en `< 2 s` (`100 %`, `0` fallos)**.

### 2.6 Question 6 — Todos los subapartados literales (pág. 27)
> *Incluye respuesta explícita a los 5 apartados del enunciado + evaluación de plan contratado:*

1. **El contador solo suma los bytes que recibe la interfaz (`rx_bytes`). ¿Por qué es el tráfico total en ambas direcciones y no la mitad?**  
   En el método gateway original, cada paquete entra una vez al portátil (bien desde el dispositivo en subida o desde el router en bajada). En nuestro montaje de **Port Mirroring**, el puerto 2 del switch transmite en un solo sentido hacia `rx_bytes` de `mirror0` todos los paquetes espejados de bajada y subida del enlace, capturando por tanto ambos sentidos en un único contador RX (con sobremuestreo parcial en flujos internos que cruzan dos puertos espejados simultáneamente).
2. **El `p95` del contador y el `p95` estimado desde Zeek no coinciden. ¿De cuál te fías para el informe de capacidad y por qué difieren?**  
   Los datos lo confirman de forma extrema: **`home-traffic` da `p95 = 60.55 Mbps` y `pico = 272.21 Mbps`**, mientras que la estimación sobre `logs-zeek.connection-home` arroja **`p95 = 14.45 Mbps` y un pico imposible de `57,337.84 Mbps` (`57.3 Gbps` en una línea de 1 Gbps)**.  
   **Me fío únicamente de `home-traffic`** porque mide bytes reales recibidos cada minuto físico en la tarjeta. Zeek registra la suma total de bytes de una conexión en el `@timestamp` del momento en que cerró/loggeó o inició el flujo: las conexiones de 29 h continuas (`camera-front` `188 GB` + `nvr-agentdvr` `172 GB`) concentran todos sus gigabytes en un único minuto (`57.3 Gbps`) dejando el resto de minutos artificialmente bajos (`p95 = 14.45 Mbps`).
3. **Tu tarifa se comercializa separando descarga y subida, pero el contador suma ambos sentidos. ¿Cómo separar descarga y subida con Zeek?**  
   Filtrando `network.direction == "outbound"` en `logs-zeek.connection-home`: **`source.bytes`** representa los bytes **subidos** desde la red doméstica hacia Internet (`188.14 GB`) y **`destination.bytes`** los bytes **descargados** desde Internet (`58.77 GB`); e invirtiendo la suma en sesiones `network.direction == "inbound"` (`source.bytes` entra, `destination.bytes` sale).
4. **¿Pudo limitar el equipo colector el tráfico de casa haciendo que el `p95` medido sea menor que la necesidad real? Usa los dos speedtests.**  
   **No.** Por arquitectura, nuestro *Port Mirroring* opera de forma pasiva fuera del camino router↔clientes. Incluso en el plano medido por los dos speedtests (`368 / 459 Mbps` durante la captura y `392.51 / 380.00 Mbps` post-captura en remoto), el techo comprobado supera en **más de 6 veces** al `p95` agregado de `60.55 Mbps` (y en más de 19× a la media WAN de `19.69 Mbps`).
5. **¿Por qué dimensionar un enlace por el `p95` y no por la media ni por el pico? En 12 horas, ¿cuántos minutos están por encima del `p95`?**  
   La **media** (`19.69 Mbps`) oculta las horas punta de la tarde dejando el enlace saturado durante streaming/descargas; el **pico absoluto** (`272.21 Mbps`) obligaría a sobrepagar por un único minuto puntual de speedtest o descarga puntual. El **`p95` (`60.55 Mbps` bruto / ~`30 Mbps` WAN)** garantiza calidad óptima el 95 % del tiempo ignorando picos transitorios del 5 %. En una captura de **12 horas (`720 minutos`)**, el 5 % equivale exactamente a **`36 minutos`** por encima del `p95` (en nuestra captura real de `1,742 minutos` / 29 h son **`~87 minutos`**).

* **Dictamen sobre el plan O2 1 Gbps simétrico:** El ancho de banda medio contratado está **infrautilizado** (`19.69 Mbps` WAN en Zeek / `19.45 Mbps` en `ER605` WAN1 = `<2 %`), pero la **simetría** resulta muy útil para sostener la subida RTMP continua (`13.1 Mbps`), sincronizaciones (incluyendo ráfagas previas observadas por Omada de hasta `25.8 GB/h` = `~57 Mbps` medios durante horas) y WireGuard sin penalizar latencias (`14–17 ms`). Con una tarifa simétrica de **`500 Mbps`** quedaría cubierto el uso real de todo el hogar con más del **85 % de margen sobre el p95**, reservando `1 Gbps` únicamente para acelerar descargas masivas puntuales. *(Confianza: alta al validar `29 h` de captura continua con el histórico de `48 h` del controlador Omada SDN.)*

---

## 3. Inventario, Enriquecimiento y Reglas de Alerta (Parte 8)

### 3.1 Índice Lookup `home-devices` y tráfico por tipo y dispositivo
Se cargaron **99 registros** (`ip,mac,name,type`) en `home-devices` cubriendo las **98 MACs únicas locales** (`0` MACs locales sin mapear en `logs-zeek.connection-home`).

**Tráfico por categoría (`device.type`):**
| `device.type` | Dispositivos | Conexiones | Tráfico total (LAN+WAN) | Internet (`out+in`) |
|---|---:|---:|---:|---:|
| `server` | `26` | `947,819` | `228.25 GB` | `179.19 GB` |
| `camera` | `3` | `1,171` | `223.17 GB` | `0.00 GB` |
| `tv` | `2` | `15,645` | `31.83 GB` | `31.79 GB` |
| `tablet` | `3` | `18,348` | `24.91 GB` | `21.99 GB` |
| `null` *(IPs externas y remoto VPN omitido)* | `—` | `29,458` | `10.53 GB` | `10.37 GB` |
| `pc` | `2` | `40,941` | `10.23 GB` | `2.20 GB` |
| `phone` | `5` | `40,772` | `9.34 GB` | `9.18 GB` |
| `laptop` | `3` | `24,280` | `2.39 GB` | `2.31 GB` |
| `vpn` | `1` | `48,315` | `1.67 GB` | `0.00 GB` |
| `iot` (`45` disp.: Tuya/LifeAIoT, `tapo-led-strip-1` L900, voz locales, Weather, smart appliance) | `45` | `10,048` | `0.58 GB` | `0.16 GB` |
| `ap` + `switch` + `router` + `nas` | `7` | `4,772` | `0.09 GB` | `0.00 GB` |

*(Detalle IoT destacado: de los `0.58 GB` totales de `45` dispositivos IoT, solo `0.16 GB` salen a Internet —nube Tuya/LifeAIoT AWS Alemania y AWS EE. UU./Irlanda—, mientras `0.42 GB` son tráfico local dominado por difusión Tuya `255.255.255.255:6667` con `207.26 MB`, audio local `music-assistant → voice-assistant-4` con `202.2 MB` y control `homeassistant-iot → tapo-led-strip-1:80` con `78.73 MB`.)*

### 3.2 Reglas ES\|QL en Kibana y Ciclo Completo en `lab-alerts`
Configuradas en Kibana como reglas `.es-query` (`searchType: "esqlQuery"`, intervalo `1m`, ventana `30d`, `notify_when: "onActionGroupChange"`, conector `lab-alerts` ID `3d77b3c3-0c7a-445b-b436-ab3ec3cc5bb2`):
1. **`home-unknown-device` (`259513c0-5508-4d3a-8372-194d5f1d7473`):** detecta MACs en `logs-zeek.connection-home` ausentes de `home-devices`.
2. **`home-night-traffic` (`e5771df8-bd97-4752-bac8-86a06ab45006`):** suma bytes entre `00:00–05:59 UTC` por `device.name` y dispara al superar umbral (`> 100 MB` en prueba / `> 2000 MB` en recuperación).

**Evidencia verificada en `lab-alerts`:**
| Timestamp UTC | Acción (`event.action`) | Regla (`rule.name`) | Severidad / Valor | Mensaje registrado |
|---|---|---|---|---|
| `2026-12-11T17:23:33.267Z` | **`fired`** | `home-unknown-device` | `high` / `1` | `bc:24:11:4e:79:2a` *(retirada temporalmente de prueba)* |
| `2026-12-11T17:23:33.270Z` | **`fired`** | `home-night-traffic` | `warning` / `6` | `: 171.7 MB; nvr-agentdvr: 1253.3 MB; music-assistant: 248.5 MB; omada-controller: 303.7 MB; zaragoza-vpn-client: 208.3 MB; phone-4: 117.8 MB;` |
| `2026-12-11T17:25:30.235Z` | **`recovered`** | `home-unknown-device` | `low` | `Recovered: all MACs in inventory` |
| `2026-12-11T17:31:42.234Z` | **`recovered`** | `home-night-traffic` | `low` | `Recovered: night traffic within limit` |

Ambas reglas quedaron comprobadas con estado final **`enabled: False`** (`execution_status: ok`) tras completar disparo y recuperación (§11.5).

### 3.3 Question 7 — Todos los subapartados literales (pág. 30)
1. **El inventario tiene una línea por IP, pero la regla 1 une por MAC. ¿Por qué no unir también el tráfico por MAC? ¿Qué pasa cuando un dispositivo tiene dos líneas y lo intentas?**  
   Porque `LOOKUP JOIN` multiplica cada evento del flujo si existen múltiples filas con la misma clave de cruce en la tabla de búsqueda. **Comprobado experimentalmente en nuestro Elasticsearch:** la MAC virtual `bc:24:11:3b:cc:b6` figura en dos filas (`wg-gateway` `10.11.11.4` y `zaragoza-vpn-client` `10.15.15.100`), y al hacer `LOOKUP JOIN home-devices ON device.mac` sus **`48,035` conexiones reales se duplicaron en `48,035 + 48,035 = 96,070` registros**, doblando artificialmente sus estadísticas de tráfico. Lo mismo sucedería con cualquier host que tuvo dos IPs DHCP.
2. **Muchos teléfonos usan una MAC aleatoria por red Wi-Fi y la rotan periódicamente. ¿Qué implica esto para la regla 1 y para un inventario basado en MAC?**  
   En nuestra captura `phone-2`, `phone-3`, `phone-4`, `tablet-2` y `laptop-4` ya operan con MAC administrada localmente, y `phone-1` cambia de MAC entre `VLAN 1` y `VLAN 105`. Cada vez que un teléfono rote su MAC aleatoria, **`home-unknown-device` disparará una falsa alarma de dispositivo intruso** y el inventario por MAC se fragmentará, obligando en un NOC real a desactivar la rotación MAC en el SSID doméstico, usar autenticación 802.1X/PSK por dispositivo o correlacionar por hostname/huella TLS.
3. **El tráfico por dispositivo tiene una fila con `device.name = null`. ¿Qué conexiones son esas? ¿Hay algún dispositivo olvidado?**  
   En `logs-zeek.connection-home`, esa fila suma `29,458` conexiones (`10.53 GB`). Consultándola directamente por `network.direction` y `source.ip` comprobamos exactamente qué es:
   * **`inbound` externo (`~10.30 GB`):** sesiones iniciadas desde Internet hacia nuestra red pública, cuya `source.ip` es externa (destaca **`88.6.89.168`** con `9,821.9 MB` —la IP pública del enlace WireGuard remoto—, **`198.41.200.33/.192.27/.200.13/.192.7`** de Cloudflare Tunnel con `~355 MB` y escaneos externos).
   * **`fe80::*` IPv6 link-local (`~73 MB`):** paquetes de descubrimiento ICMPv6/UDP sin IPv4.
   * **Un dispositivo remoto sí omitido en el CSV (`internal`):** **`10.15.15.33`** (`9,797` conexiones, **`157.27 MB`**), un cliente de la subred VPN remota conectado a través de `wg-gateway` que no se había añadido inicialmente a `home-devices.csv` junto a `10.15.15.100`.
4. **¿Por qué necesitan una ventana de `30 días` sobre estos datos y qué cambiaría (`ventana`, `frecuencia`, `recuperación`) en un Elastic en tiempo real?**  
   Porque los logs proceden de una captura histórica del `6–7 de diciembre`, de modo que días después quedarían fuera de una ventana móvil de 5–15 minutos. Si Zeek alimentara Elastic en directo desde `mirror0`, se ajustaría la regla a **`ventana: 5m–15m`** (o `6h` deslizante durante la noche para tráfico nocturno), **`schedule: 1m–5m`** y la **recuperación sería automática** en cuanto cesase la actividad del host o se registrase su MAC.
5. **¿Cómo elegiste las horas y el límite de la regla 2 con tus datos? ¿Qué actividad normal la dispararía igual (falso positivo)?**  
   Las horas **`00:00–05:59 UTC`** (`01:00–06:59 CET`) reflejan el mínimo nocturno real observado en `traffic.csv` y `conn.log` (`245–409 MB/h`). El umbral `> 100 MB` del enunciado disparó sobre 6 nodos (`nvr-agentdvr` `1,253.3 MB`, `omada-controller` `303.7 MB`, `music-assistant` `248.5 MB`, `zaragoza-vpn-client` `208.3 MB`, `null` `171.7 MB` y `phone-4` `117.8 MB`), mientras `> 2000 MB` permitió comprobar la recuperación. En operación normal, dispararían falsos positivos **las grabaciones/emisiones 24×7 del NVR, actualizaciones nocturnas desatendidas de Windows/Ubuntu o backups nocturnos de móviles al cargarse**, por lo que conviene excluir servidores `server` y aplicar umbrales específicos por `device.type`.

---

## 4. Instancia de Defensa Propia y Registro de Uso de IA (*AI Log*, §14–§16)

* **Instancia evaluada (`a2-elastic` `10.11.11.205`):** Por autorización del profesor, la defensa en directo se ejecuta directamente sobre nuestro servidor Elasticsearch + Kibana propio (`10.11.11.205`), sin subir datos a `d12-elastic-153`. Se conserva `Capture/home-logs-d12.zip` (`120.64 MB`, `33` archivos) únicamente como respaldo local opcional.

| # | Prompt / consulta clave a la IA | Propuesta inicial de la IA | Qué estaba mal o faltaba y cómo se detectó/corrigió |
|---|---|---|---|
| 1 | *Genera la consulta ES\|QL de `home-traffic` para comparar media, p95 y pico frente al estimador sobre Zeek.* | Consultas iniciales asumiendo columna `mbps` inexistente en `home-traffic` y aceptando inicialmente el `p95` de Zeek sin aislar dirección. | Verificación directa de esquema (`FROM home-traffic \| LIMIT 1`): `home-traffic` solo almacena `bytes`, por lo que se calculó `EVAL mbps = bytes * 8.0 / 60.0 / 1e6`; al comparar `p95` (`60.55` vs `14.45`) y pico (`272` vs `57,338 Mbps`) se demostró la distorsión por flujos largos en Zeek. |
| 2 | *Separa el tráfico puro hacia Internet del tráfico interno del mirror para dimensionar la fibra O2 1 Gbps.* | Inicialmente tomó `42.27 Mbps` (`552.21 GB`) de `home-traffic` como demanda de Internet. | Contrastando `BY network.direction` en `logs-zeek.connection-home`, se aislaron **`285.78 GB` `internal`** (cámaras↔NVR + duplicación ×2 del mirror) frente a **`257.20 GB` externos reales (`19.69 Mbps` medios)**. |
| 3 | *Investiga por qué la red doméstica sube más tráfico (`188.14 GB`) que descarga (`58.77 GB`) hacia Internet.* | Hipótesis genérica de backups cloud desde PCs/móviles. | Agrupando `outbound` por `device.name` y puerto se aisló **`nvr-agentdvr → 35.55.22.43:1935` (`171.96 GB`)**: excluyendo `:1935` el hogar vuelve al ratio normal **`16.18 GB` subida / `57.23 GB` bajada**. |
| 4 | *Carga el inventario `home-devices.csv` sin duplicar filas en los `LOOKUP JOIN ON source.ip`.* | Al generar `laptop-2` y `laptop-3`, ambos apuntaban inicialmente a `192.168.0.134`. | Elasticsearch exige unicidad de clave de cruce o duplica estadísticas; se dejó vacía la IP de `laptop-3` (`,a8:e2:91:16:1b:26,laptop-3,laptop`) logrando `0` duplicados en joins por IP y `0` MACs locales sin mapear. |
| 5 | *Despliega las dos reglas ES\|QL en Kibana vía API y valida `fired` → `recovered`.* | Primeros `POST`/`PUT` fallaron con HTTP `400` por diferencias de esquema Kibana (`rule_type_id`, `searchType: "esqlQuery"`, `connector_type_id`). | Inspeccionando reglas existentes por `GET` se corrigió el payload (`PUT cleanly: 200 OK`), verificando en `lab-alerts` los eventos `fired` y `recovered` de ambas reglas antes de deshabilitarlas (`204`). |
| 6 | *Corrige nombres técnicos del inventario (`dns-pihole`, `tapo-led-strip-1`, `voice-assistant-1..5`) y explica `null`.* | Inventario inicial citaba AdGuard, robot aspirador, asistentes Alexa e ignoraba qué contenía la fila `device.name = null`. | Corregido y recargado en `a2-elastic` (`n:99`) con verificación en `dhcp.log` (`L900`) y consulta por `network.direction` sobre `null` (detectando `88.6.89.168`, Cloudflare Tunnel y el cliente VPN remoto olvidado `10.15.15.33`). |
| 7 | *Ejecuta y documenta el test de velocidad post-captura sin poder acudir físicamente a `desktop-pc-1`.* | Primer `curl` a Cloudflare `__down` devolvió `403` (`0 Mbps`). | Se validó descarga multi-hilo europea sobre OVH (`proof.ovh.net` → **`392.51 Mbps`** / `357.09 Mbps`) y subida multi-hilo en Cloudflare (`380.00 Mbps`) directamente desde `a2-elastic-node` (`10.11.11.205`). |
