# Consultas ES|QL, Inventario y Reglas de Alerta — Gestión de Red (NM, Partes 7 y 8)

Evidencia reproducible ejecutada sobre `a2-elastic` (`10.11.11.205`) para la captura `capture-20261206-1558` (`2026-12-06 15:58:07 UTC` → `2026-12-07 21:00:30 UTC`).

---

## 1. Consultas de Capacidad (Parte 7)

### 1.1 Resumen global de tráfico (`home-traffic`, ventanas de 1 minuto)
```esql
FROM home-traffic
| EVAL mbps = bytes * 8.0 / 60.0 / 1e6
| STATS mins = COUNT(*),
        avg_mbps = ROUND(AVG(mbps), 2),
        p95_mbps = ROUND(PERCENTILE(mbps, 95), 2),
        peak_mbps = ROUND(MAX(mbps), 2),
        total_gb = ROUND(SUM(bytes) / 1e9, 2)
```
**Resultado observado:**
| `mins` | `avg_mbps` | `p95_mbps` | `peak_mbps` | `total_gb` |
|---:|---:|---:|---:|---:|
| `1742` | `42.27` | `60.55` | `272.21` | `552.21` |

Top 5 minutos de mayor bitrate en `home-traffic`:
| `@timestamp` | `mbps` | `bytes` | Contexto |
|---|---:|---:|---|
| `2026-12-06T16:03:06.000Z` | `272.21` | `2041599777` | Speedtest manual en `192.168.0.139` (`368/459 Mbps`) + tráfico de fondo |
| `2026-12-06T17:58:07.000Z` | `94.91` | `711815948` | Pico vespertino doméstico |
| `2026-12-06T18:00:07.000Z` | `90.46` | `678450300` | Pico vespertino doméstico |
| `2026-12-06T17:59:07.000Z` | `88.76` | `665707938` | Pico vespertino doméstico |
| `2026-12-06T16:44:06.000Z` | `81.01` | `607567576` | Streaming / actividad tarde |

Top 5 horas más cargadas (`home-traffic`):
```esql
FROM home-traffic
| STATS mb = ROUND(SUM(bytes) / 1000000.0, 1),
        avg_mbps = ROUND(SUM(bytes)*8.0/3600.0/1e6, 2)
  BY hour = BUCKET(@timestamp, 1 hour)
| SORT mb DESC | LIMIT 5
```
| `hour` | `mb` | `avg_mbps` |
|---|---:|---:|
| `2026-12-07T14:00:00.000Z` | `27,101.5` | `60.23` |
| `2026-12-07T15:00:00.000Z` | `26,624.1` | `59.16` |
| `2026-12-07T16:00:00.000Z` | `22,886.1` | `50.86` |
| `2026-12-06T16:00:00.000Z` | `22,218.3` | `49.37` |
| `2026-12-06T21:00:00.000Z` | `20,746.2` | `46.10` |

Estimación equivalente desde Zeek `logs-zeek.connection-home` (para contraste en **Question 6.2**):
```esql
FROM logs-zeek.connection-home
| EVAL b = COALESCE(source.bytes, 0) + COALESCE(destination.bytes, 0)
| STATS bytes = SUM(b) BY minute = BUCKET(@timestamp, 1 minute)
| EVAL mbps = bytes * 8 / 60 / 1000000.0
| STATS minutes = COUNT(*), avg = ROUND(AVG(mbps), 2),
        p95 = ROUND(PERCENTILE(mbps, 95), 2), peak = ROUND(MAX(mbps), 2)
```
| `minutes` | `avg` | `p95` | `peak` | Interpretación |
|---:|---:|---:|---:|---|
| `1,743` | `41.54` | `14.45` | `57,337.84` | Pico irreal de `57.3 Gbps` al volcar Zeek flujos continuos de 29 h en su minuto de registro; debe usarse `home-traffic` (`p95 = 60.55 Mbps`). |

### 1.2 Tráfico puro hacia Internet vs tráfico interno (Zeek `logs-zeek.connection-home`)
Al utilizar Port Mirroring de **todos los puertos** de `SG2218`, `home-traffic` agrega tanto el tráfico hacia Internet como el tráfico LAN/inter-VLAN (p. ej. cámaras → NVR) con duplicación ×2. Para dimensionar el enlace ISP de 1 Gbps se separa por `network.direction`:

```esql
FROM logs-zeek.connection-home
| WHERE network.direction IN ("outbound", "inbound")
| STATS conns = COUNT(*),
        total_gb = ROUND(SUM(COALESCE(source.bytes,0)+COALESCE(destination.bytes,0))/1e9, 2),
        avg_mbps = ROUND(SUM(COALESCE(source.bytes,0)+COALESCE(destination.bytes,0))*8.0/(1742*60)/1e6, 2)
```
**Resultado observado:** `151,963` conexiones externas, `257.20 GB` totales, **`19.69 Mbps` medios reales sobre el enlace ISP** (vs `42.27 Mbps` brutos en `home-traffic`).

Desglose por dirección:
```esql
FROM logs-zeek.connection-home
| STATS conns = COUNT(*),
        up_gb = ROUND(SUM(COALESCE(source.bytes,0))/1e9, 2),
        down_gb = ROUND(SUM(COALESCE(destination.bytes,0))/1e9, 2),
        total_gb = ROUND(SUM(COALESCE(source.bytes,0)+COALESCE(destination.bytes,0))/1e9, 2)
  BY network.direction
| SORT total_gb DESC
```
| `network.direction` | `conns` | `up_gb` | `down_gb` | `total_gb` |
|---|---:|---:|---:|---:|
| `internal` | `1,029,606` | `236.87` | `48.92` | `285.78` |
| `outbound` | `150,259` | `188.14` | `58.77` | `246.90` |
| `inbound` | `1,704` | `1.95` | `8.34` | `10.29` |

Aislamiento de asimetría en subida sin el stream RTMP (`destination.port != 1935`):
```esql
FROM logs-zeek.connection-home
| WHERE network.direction == "outbound" AND destination.port != 1935
| STATS conns = COUNT(*),
        up_gb = ROUND(SUM(COALESCE(source.bytes,0))/1e9, 2),
        down_gb = ROUND(SUM(COALESCE(destination.bytes,0))/1e9, 2),
        total_gb = ROUND(SUM(COALESCE(source.bytes,0)+COALESCE(destination.bytes,0))/1e9, 2)
```
| `conns` | `up_gb` | `down_gb` | `total_gb` | Interpretación |
|---:|---:|---:|---:|---|
| `147,403` | `16.18` | `57.23` | `73.41` | El 91.4 % (`171.96 GB`) de la subida `outbound` se debe al flujo continuo RTMP `10.11.11.18 → 35.55.22.43:1935`; sin él, domina la descarga (`3.54×` subida). |

### 1.3 Top 10 consumidores `outbound` hacia Internet
```esql
FROM logs-zeek.connection-home
| WHERE network.direction == "outbound"
| LOOKUP JOIN home-devices ON source.ip
| STATS conns = COUNT(*),
        up_gb = ROUND(SUM(COALESCE(source.bytes,0))/1e9, 2),
        down_gb = ROUND(SUM(COALESCE(destination.bytes,0))/1e9, 2),
        total_gb = ROUND(SUM(COALESCE(source.bytes,0)+COALESCE(destination.bytes,0))/1e9, 2)
  BY device.name, device.type, source.ip
| SORT total_gb DESC
| LIMIT 10
```
| `device.name` | `device.type` | `source.ip` | `conns` | `up_gb` | `down_gb` | `total_gb` |
|---|---|---|---:|---:|---:|---:|
| `nvr-agentdvr` | `server` | `10.11.11.18` | `2,339` | `172.03` | `4.52` | `176.55` |
| `tv-living-room` | `tv` | `192.168.0.125` | `4,501` | `0.27` | `29.89` | `30.16` |
| `tablet-1` | `tablet` | `192.168.0.131` | `3,438` | `13.43` | `4.87` | `18.30` |
| `phone-1` | `phone` | `192.168.0.129` | `15,314` | `0.24` | `5.73` | `5.97` |
| `tablet-2` | `tablet` | `192.168.0.130` | `1,953` | `0.10` | `3.53` | `3.63` |
| `desktop-pc-1` | `pc` | `192.168.0.139` | `1,914` | `0.88` | `1.19` | `2.07` |
| `fire-tv-stick` | `tv` | `192.168.0.132` | `5,006` | `0.07` | `1.56` | `1.63` |
| `phone-3` | `phone` | `192.168.0.127` | `6,002` | `0.07` | `1.41` | `1.48` |
| `laptop-1` | `laptop` | `192.168.0.133` | `3,941` | `0.36` | `1.09` | `1.45` |
| `phone-2` | `phone` | `192.168.0.102` | `5,003` | `0.10` | `1.25` | `1.35` |

---

## 2. Inventario y Enriquecimiento (`home-devices`, Parte 8)

* **Archivo origen:** [analysis/nm/home-devices.csv](home-devices.csv) (`99` entradas anonimizadas: `ip,mac,name,type`, cubriendo las `98` MACs únicas locales observadas).
* **Carga en Elasticsearch:** `/root/load-home-devices.sh /root/home-devices.csv` en `a2-elastic` (`{"errors":false,"n":99}`).
* **Validación de cobertura MAC (`0` MACs sin mapear):**
```esql
FROM logs-zeek.connection-home
| WHERE source.mac IS NOT NULL
| EVAL device.mac = source.mac
| LOOKUP JOIN home-devices ON device.mac
| WHERE device.name IS NULL
| STATS conns = COUNT(*) BY source.mac
```
*(Resultado: **0 filas** — todas las MACs de origen presentes en `logs-zeek.connection-home` están mapeadas en `home-devices`.)*

### 2.1 Tráfico agrupado por `device.type`
```esql
FROM logs-zeek.connection-home
| LOOKUP JOIN home-devices ON source.ip
| STATS devices = COUNT_DISTINCT(device.name),
        conns = COUNT(*),
        total_gb = ROUND(SUM(COALESCE(source.bytes,0)+COALESCE(destination.bytes,0))/1e9, 2),
        out_gb = ROUND(SUM(CASE(network.direction IN ("outbound","inbound"), COALESCE(source.bytes,0)+COALESCE(destination.bytes,0), 0))/1e9, 2)
  BY device.type
| SORT total_gb DESC
```
| `device.type` | `devices` | `conns` | `total_gb` (LAN+WAN) | `out_gb` (Internet) |
|---|---:|---:|---:|---:|
| `server` | `26` | `947,819` | `228.25` | `179.19` |
| `camera` | `3` | `1,171` | `223.17` | `0.00` |
| `tv` | `2` | `15,645` | `31.83` | `31.79` |
| `tablet` | `3` | `18,348` | `24.91` | `21.99` |
| `null` *(IPs externas entrantes)* | `0` | `29,458` | `10.53` | `10.37` |
| `pc` | `2` | `40,941` | `10.23` | `2.20` |
| `phone` | `5` | `40,772` | `9.34` | `9.18` |
| `laptop` | `3` | `24,280` | `2.39` | `2.31` |
| `vpn` | `1` | `48,315` | `1.67` | `0.00` |
| `iot` | `45` | `10,048` | `0.58` | `0.16` |
| `ap` | `3` | `96` | `0.04` | `0.00` |
| `switch` | `2` | `107` | `0.03` | `0.00` |
| `router` | `1` | `4,017` | `0.01` | `0.00` |
| `nas` | `1` | `552` | `0.01` | `0.00` |

### 2.2 Actividad nocturna por dispositivo (`00:00–05:59 UTC`)
```esql
FROM logs-zeek.connection-home
| WHERE DATE_EXTRACT("HOUR_OF_DAY", @timestamp) < 6
| LOOKUP JOIN home-devices ON source.ip
| STATS conns = COUNT(*),
        mb = ROUND(SUM(COALESCE(source.bytes,0)+COALESCE(destination.bytes,0))/1e6, 1)
  BY device.name, device.type
| SORT mb DESC
| LIMIT 15
```
Top 6 por encima de `100 MB`: `nvr-agentdvr` (`1,253.3 MB`), `omada-controller` (`303.7 MB`), `music-assistant` (`248.5 MB`), `zaragoza-vpn-client` (`208.3 MB`), `null` / conexiones entrantes externas (`171.7 MB`) y `phone-4` (`117.8 MB`).

### 2.3 Validación experimental de Question 7 (`JOIN ON device.mac` y desglose `null`)
```esql
-- Prueba Q7.1: qué ocurre al cruzar tráfico por MAC con MAC virtual compartida
FROM logs-zeek.connection-home
| WHERE source.mac == "bc:24:11:3b:cc:b6"
| EVAL device.mac = source.mac
| LOOKUP JOIN home-devices ON device.mac
| STATS conns = COUNT(*) BY device.name, device.mac
```
Resultado: **`wg-gateway` (`48,035` conns)** + **`zaragoza-vpn-client` (`48,035` conns)** = **`96,070` filas** (duplica exactamente cada conexión real).

```esql
-- Prueba Q7.3: qué compone exactamente device.name IS NULL
FROM logs-zeek.connection-home
| LOOKUP JOIN home-devices ON source.ip
| WHERE device.name IS NULL
| STATS conns = COUNT(*), mb = ROUND(SUM(COALESCE(source.bytes,0)+COALESCE(destination.bytes,0))/1e6, 2)
  BY network.direction, source.ip
| SORT mb DESC | LIMIT 12
```
Resultado principal: `88.6.89.168` (`inbound`, `9,821.9 MB`), `198.41.200.33` + IPs Cloudflare (`inbound`, `~355 MB`), **`10.15.15.33` (`internal`, `9,797` conns, `157.27 MB`, cliente VPN remoto no incluido en el CSV)** y enlaces IPv6 `fe80::*` (`outbound` local, `~73 MB`).

---

## 3. Reglas de Alerta Kibana ES|QL (Parte 8, §11)

Conector destino utilizado: `lab-alerts` (`id: 3d77b3c3-0c7a-445b-b436-ab3ec3cc5bb2`, tipo `.index`, índice `lab-alerts`). Ambas reglas configuradas con `rule_type_id: ".es-query"`, `searchType: "esqlQuery"`, intervalo `1m`, ventana `30d` y `notify_when: "onActionGroupChange"`.

### Regla 1: `home-unknown-device` (`id: 259513c0-5508-4d3a-8372-194d5f1d7473`)
Detecta direcciones MAC no registradas en `home-devices` (excluyendo gestión / tráfico externo sin MAC local):
```esql
FROM logs-zeek.connection-home
| WHERE source.mac IS NOT NULL
| EVAL device.mac = source.mac
| LOOKUP JOIN home-devices ON device.mac
| WHERE device.name IS NULL
| STATS first_seen = MIN(@timestamp), conns = COUNT(*) BY source.mac
```
* **Prueba de disparo (`fired`):** Se eliminó temporalmente `homelab-vm-25` (`bc:24:11:4e:79:2a`) de `home-devices` (`/tmp/home-devices-missing1.csv`). En la siguiente evaluación (1 min), la regla disparó con severidad `high`, valor `1` y mensaje `bc:24:11:4e:79:2a`.
* **Prueba de recuperación (`recovered`):** Se recargó el inventario completo (`99` filas). La regla emitió `recovered` (`Recovery: all MACs in inventory`).
* **Estado final (§11.5):** Deshabilitada (`enabled: False`, HTTP `204`).

### Regla 2: `home-night-traffic` (`id: e5771df8-bd97-4752-bac8-86a06ab45006`)
Detecta dispositivos que superan un umbral nocturno configurable (`00:00–05:59 UTC`):
```esql
FROM logs-zeek.connection-home
| WHERE DATE_EXTRACT("HOUR_OF_DAY", @timestamp) < 6
| LOOKUP JOIN home-devices ON source.ip
| EVAL mb = (COALESCE(source.bytes, 0) + COALESCE(destination.bytes, 0)) / 1000000.0
| STATS mb = ROUND(SUM(mb), 1) BY device.name
| WHERE mb > 100   -- umbral > 2000 MB aplicado en la fase de recuperación
```
* **Prueba de disparo (`fired`):** Con umbral `> 100 MB`, disparó con severidad `warning`, valor `6` y detalle de los 6 origenes que superaron `100 MB`.
* **Prueba de recuperación (`recovered`):** Ajustando el umbral de alerta a `> 2000 MB`, en la siguiente evaluación pasó a estado `recovered` (`Recovered: night traffic within limit`).
* **Estado final (§11.5):** Deshabilitada (`enabled: False`, HTTP `204`).

### Evidencia verificada en `lab-alerts`
```esql
FROM lab-alerts | WHERE rule.name LIKE "home-*" | KEEP @timestamp, event.action, rule.name, alert.severity, alert.value, message | SORT @timestamp
```
| `@timestamp` | `event.action` | `rule.name` | `alert.severity` | `alert.value` | `message` |
|---|---|---|---|---|---|
| `2026-12-11T17:23:33.267Z` | `fired` | `home-unknown-device` | `high` | `1` | `bc:24:11:4e:79:2a` |
| `2026-12-11T17:23:33.270Z` | `fired` | `home-night-traffic` | `warning` | `6` | `: 171.7 MB; nvr-agentdvr: 1253.3 MB; music-assistant: 248.5 MB; omada-controller: 303.7 MB; zaragoza-vpn-client: 208.3 MB; phone-4: 117.8 MB;` |
| `2026-12-11T17:25:30.235Z` | `recovered` | `home-unknown-device` | `low` | `null` | `Recovered: all MACs in inventory` |
| `2026-12-11T17:26:42.238Z` | `fired` | `home-night-traffic` | `warning` | `6` | *(re-disparo antes del ajuste de umbral)* |
| `2026-12-11T17:29:06.242Z` | `fired` | `home-night-traffic` | `warning` | `6` | *(evaluación intermedia)* |
| `2026-12-11T17:31:42.234Z` | `recovered` | `home-night-traffic` | `low` | `null` | `Recovered: night traffic within limit` |

---

## 4. Instancia de defensa propia y copia portable de respaldo

* **Instancia principal de defensa:** `a2-elastic` (`10.11.11.205`), donde ya están indexados todos los logs de las 29 h, `home-traffic`, `home-devices` y el historial de `lab-alerts` (no requiere subida a `d12-elastic-153`).
* **Copia portable opcional (`Capture/home-logs-d12.zip`):** `120.64 MB`, `33` archivos, verificación `ZipFile.testzip() == None` con `a2-data/capture-20261206-1558/{traffic.csv, zeek/*.log, suricata/eve.json}`.
