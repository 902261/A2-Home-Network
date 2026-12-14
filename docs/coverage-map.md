# Mapa de Cobertura — Parte 5 (*What the Capture Did Not See*)

Mapa de cobertura definitivo correspondiente a la captura de **29 horas** (`capture-20261206-1558`), común para **Seguridad en Redes y Servicios (NS)** y **Gestión de Red (NM)**.

* **Ventana temporal efectiva:** `2026-12-06 15:58:07 UTC` → `2026-12-07 21:00:30 UTC` (`2026-12-06 16:58:07` → `2026-12-07 22:00:30` CET `+01:00`, duración total **29 h 02 min 23 s**).
* **Punto de observación:** Port Mirroring de **todos los puertos** del switch `TP-Link SG2218` (incluyendo el switch `SG2008P` conectado en cascada por el puerto 16) hacia el puerto 2 → interfaz física `enp3s0f1` (`vmbr2`) en `PROXMOX-LAB` → VM colectora `a2-capture` (`10.11.11.204`, interfaz `mirror0` en modo promiscuo con LRO/GRO/TSO desactivados).
* **Volumen y pérdidas registradas:** `552.69 GB` y `552.77M` paquetes en `mirror0`. Pérdidas de captura mínimas tras ajuste de buffers y filtros: `tcpdump` **0.012 %** (`66,760 / 551,865,094` paquetes), `suricata` **0.125 %** (`686,783 / 551,588,730` paquetes) y `zeek` **0 pérdidas de kernel** (tasa de hueco TCP observada por `capture_loss.log`: `0.14 %–0.27 %`). Eventos anotados en [docs/capture-notes.md](capture-notes.md).

---

## 1. Cobertura por VLAN / Segmento

| VLAN | Nombre / Subred | ¿Pasa por el mirror `SG2218` (todos los puertos)? | Qué se ve | Qué NO se ve |
|:---:|---|:---:|---|---|
| **1** | `Default` (`192.168.0.0/24`) | Sí | Tráfico hacia Internet, inter-VLAN e intra-VLAN que atraviesa `SG2218` o sus APs | Tráfico conmutado localmente dentro de `SG2008P` sin subir al `SG2218`, o tráfico directo entre clientes Wi-Fi en el mismo AP si *client isolation* no fuerza subida al switch |
| **10** | `Guests` (`10.10.10.0/24`) | Sí (potencial) | Ningún cliente activo durante las 29 h de captura | No hubo dispositivos conectados durante la ventana |
| **11** | `Servers / Homelab` (`10.11.11.0/24`) | Sí (excepto tráfico interno de puente en el mismo hipervisor) | Salidas WAN, DNS (`10.11.11.3`), tráfico inter-VLAN (p. ej. RTSP hacia `nvr-agentdvr` `10.11.11.18`), túnel UDP WireGuard (`10.11.11.4:51821`) y descifrado interno | Tráfico oeste-este puro entre VMs/contenedores dentro del mismo bridge interno del hipervisor (`PROXMOX-LAB`) que no sale hacia el puerto físico del switch |
| **20** | `Cameras` (`192.168.20.0/24`) | Sí | Flujos RTSP/HTTPS inter-VLAN de las 3 cámaras hacia `nvr-agentdvr` (`10.11.11.18`, VLAN 11) y chequeos NTP/cloud | Peticiones estrictamente internas cámara↔cámara dentro de `SG2008P` si no atraviesan `SG2218` |
| **30** | `Web Service / DMZ` (`10.30.30.0/24`) | Sí | Tráfico WAN/entrante (`web-db-dmz`, `weather-web-dmz` en puertos `21`, `30005`, etc.) e inter-VLAN | Tráfico interno `10.30.30.10 ↔ 10.30.30.20` si queda encapsulado en puente interno |
| **105** | `IoT` (`192.168.105.0/24`) | Sí | Salida a Internet (cloud Tuya/LifeAIoT, NTP, DNS directo) y comunicación hacia `homeassistant-iot` (`192.168.105.25`) cuando pasa por AP/switch | Tráfico BLE/Zigbee/Thread que no pasa por Ethernet/Wi-Fi, y tramas directas Wi-Fi en un mismo AP si no cruzan el puerto troncal |
| **Sitio remoto VPN** | `10.15.15.0/24` (vía WireGuard) | Parcial | Paquetes cifrados UDP/51821 (`88.6.89.168 ↔ 10.11.11.4`) **y** flujos ya descifrados que cruzan el gateway WireGuard (`10.15.15.100`, `10.15.15.33`, `10.15.15.26 ↔ VLAN 11/VLAN 1`) | Tráfico local en la vivienda remota (`10.15.15.0/24`) o salida directa a Internet desde el router remoto que no atraviesa el túnel |

---

## 2. Inventario de Cobertura por Dispositivo (99 entradas, 98 MACs únicas)

Todos los identificadores siguen estrictamente la regla de anonimización (§13): nombres funcionales por rol/ubicación, sin nombres personales. Listado completo coherente con [analysis/nm/home-devices.csv](../analysis/nm/home-devices.csv). Como validación cruzada independiente, el controlador **Omada SDN** contabilizó exactamente **`96` clientes activos** (`39` cableados + `57` Wi-Fi: `40` en SSID `IoT`, `12` en `<SSID-principal>-5G`, `7` en `<SSID-principal>-2.4G` y `0` en `<SSID-invitados>`) más **`6` dispositivos de infraestructura** (`1` router, `2` switches, `3` APs), cuadrando con nuestras `98` MACs únicas observadas:

### 2.1 Infraestructura de red y servidores físicos (`VLAN 1`)
| Dispositivo | Tipo | MAC | IP | ¿Capturado? | Observación |
|---|---|---|---|:---:|---|
| `router-er605` | `router` | `54:af:97:97:46:97` | `192.168.0.1` | Sí | Gateway multi-VLAN e interfaz LAN hacia Internet (O2 1 Gbps) |
| `switch-sg2218` | `switch` | `9c:a2:f4:0f:7a:5a` | `192.168.0.100` | Sí | Switch principal con port mirroring de todos los puertos → puerto 2 |
| `switch-sg2008p` | `switch` | `a8:29:48:eb:47:c6` | `192.168.0.145` | Sí | Switch PoE en cascada (puerto 16 de `SG2218`) |
| `ap-attic` | `ap` | `1c:61:b4:79:fe:1c` | `192.168.0.103` | Sí | Punto de acceso Omada ático |
| `ap-living-room` | `ap` | `28:87:ba:b5:9f:54` | `192.168.0.185` | Sí | Punto de acceso Omada salón |
| `ap-storage` | `ap` | `34:60:f9:f2:73:92` | `192.168.0.117` | Sí | Punto de acceso Omada trastero |
| `proxmox-host-mgmt` | `server` | `b4:99:ba:b4:6d:7c` | `192.168.0.20` | Sí | Host de virtualización (gestión) |
| `proxmox-host-ilo` | `server` | `b4:99:ba:b4:6d:84` | `192.168.0.101` | Sí | Interfaz IPMI/iLO |
| `proxmox-mirror-nic` | `server` | `b4:99:ba:b4:6d:7e` | *(L2 sin IP)* | Sí | NIC física `enp3s0f1` receptora del mirror |

### 2.2 Equipos de usuario, TVs y puente domótico en `VLAN 1` (`192.168.0.0/24`)
| Dispositivo | Tipo | MAC | IP | ¿Capturado? | Observación |
|---|---|---|---|:---:|---|
| `omada-admin-pc` | `pc` | `d6:ca:37:a3:3a:c7` | `192.168.0.115` | Sí | Estación con consola Omada / descarga caché Microsoft Delivery Optimization |
| `desktop-pc-1` | `pc` | `10:e7:c6:42:29:72` | `192.168.0.139` | Sí | PC de sobremesa (ejecutó speedtest y consulta DNS marcador §12) |
| `laptop-1` | `laptop` | `a8:e2:91:16:63:ba` | `192.168.0.133` | Sí | Portátil Windows (`omada` / MS Office updates) |
| `laptop-2` | `laptop` | `10:68:38:6e:5b:f5` | `192.168.0.134` | Sí | Portátil secundario (compartió IP `.134` en DHCP en momentos distintos) |
| `laptop-3` | `laptop` | `a8:e2:91:16:1b:26` | *(ren. IP `.134`)* | Sí | Portátil terciario (identificado por MAC distinta en `dhcp.log`) |
| `laptop-4` | `laptop` | `5e:80:ba:fb:30:ef` | `192.168.0.128` | Sí | Portátil (MAC administrada localmente) |
| `phone-1` | `phone` | `80:19:70:98:76:d0` | `192.168.0.129` | Sí | Smartphone en `VLAN 1` (también aparece como `phone-1-iot-mac` en `VLAN 105`) |
| `phone-2` | `phone` | `3a:6f:2d:8e:aa:19` | `192.168.0.102` | Sí | Smartphone con MAC privada/aleatoria y uso puntual de DoH |
| `phone-3` | `phone` | `3e:8f:7b:1e:68:40` | `192.168.0.127` | Sí | Smartphone con MAC privada/aleatoria y uso puntual de DoH |
| `phone-4` | `phone` | `7a:21:ac:f3:f4:68` | `192.168.0.135` | Sí | Smartphone con MAC privada/aleatoria |
| `tablet-1` | `tablet` | `a0:d7:22:55:1c:38` | `192.168.0.131` | Sí | Tablet en `VLAN 1` |
| `tablet-2` | `tablet` | `96:dd:54:49:d6:9f` | `192.168.0.130` | Sí | Tablet con MAC aleatoria y consultas DoT (`:853`) |
| `tablet-3` | `tablet` | `78:00:9e:de:66:12` | `192.168.0.80` | Sí | Tablet Samsung |
| `tv-living-room` | `tv` | `b8:52:e0:1c:e0:45` | `192.168.0.125` | Sí | Smart TV salón (mayor consumidor de streaming y pico horario) |
| `fire-tv-stick` | `tv` | `0c:43:f9:de:6c:f0` | `192.168.0.132` | Sí | Reproductor Amazon Fire TV |
| `weather-station` | `iot` | `00:1d:0a:01:1c:76` | `192.168.0.126` | Sí | Estación meteorológica Davis/WeatherLink (`54.172.164.1:80`) |
| `ha-bridge-vm` | `server` | `bc:24:11:90:d6:ca` | `192.168.0.122` | Sí | VM puente domótico / casting en `VLAN 1` |
| `voice-assistant-1`..`5` | `iot` | `f4:65:0b:*`, `3c:84:27:*`, `a4:cb:8f:*` | `192.168.0.90–.94` | Sí | 5 satélites de voz/audio locales (tráfico local hacia `music-assistant` y `ha-bridge-vm`, sin nube externa) |

### 2.3 Servidores y contenedores `VLAN 11` (`10.11.11.0/24`) y `VLAN 30` (`10.30.30.0/24`)
| Dispositivo | Tipo | MAC | IP | ¿Capturado? | Observación |
|---|---|---|---|:---:|---|
| `dns-pihole` | `server` | `02:42:c0:a8:00:c0` | `10.11.11.3` | Sí | Resolvedor DNS interno con Pi-hole |
| `wg-gateway` | `server` | `bc:24:11:3b:cc:b6` | `10.11.11.4` | Sí | Pasarela VPN WireGuard (comparte MAC virtual con `zaragoza-vpn-client`) |
| `reverse-proxy-media` | `server` | `bc:24:11:50:10:9f` | `10.11.11.5` | Sí | Proxy inverso y servicios multimedia |
| `rustdesk-server` | `server` | `bc:24:11:e5:d8:c9` | `10.11.11.6` | Sí | Servidor propio de soporte remoto RustDesk (`:21114`) |
| `docker-nas-node` | `server` | `a8:a1:59:6f:8a:8c` | `10.11.11.10` | Sí | Nodo Docker / aplicaciones |
| `nas-truenas` | `nas` | `bc:24:11:da:55:05` | `10.11.11.11` | Sí | Almacenamiento principal TrueNAS (SMB/NFS) |
| `omada-controller` | `server` | `bc:24:11:ad:f6:3b` | `10.11.11.13` | Sí | Controlador Omada SDN (gestión de switch/APs cada 20 s) |
| `cloudflared-tunnel` | `server` | `bc:24:11:09:57:86` | `10.11.11.14` | Sí | Conector Cloudflare Tunnel (`region1.v2.argotunnel.com`) |
| `music-assistant` | `server` | `02:8c:90:56:55:d7` | `10.11.11.16` | Sí | Servidor de audio doméstico (con DoT y polling cada 10 s) |
| `nvr-agentdvr` | `server` | `bc:24:11:45:10:2b` | `10.11.11.18` | Sí | Grabador AgentDVR (recibe RTSP de VLAN 20 y emite RTMP `171.96 GB` a AWS) |
| `ups-nut-server` | `server` | `bc:24:11:82:e9:9d` | `10.11.11.19` | Sí | Monitorización SAI (NUT) |
| `mongodb-node` | `server` | `bc:24:11:6e:4a:5e` | `10.11.11.22` | Sí | Base de datos MongoDB |
| `o2-cloud-sync-1`, `-2` | `server` | `bc:24:11:d3:ba:d7`, `b1:8d:ce` | `10.11.11.23`, `.24` | Sí | Nodos de sincronización (`cloud.o2online.es`) |
| `homelab-vm-02/15/17/20/25` | `server` | `bc:24:11:*` | `10.11.11.2/.15/.17/.20/.25` | Sí | Máquinas virtuales auxiliares del laboratorio doméstico |
| `a2-capture-probe` | `server` | `bc:24:11:af:c4:b6` | `10.11.11.204` | Sí | Sonda de captura de este trabajo (se excluye/aísla tráfico de gestión) |
| `a2-elastic-node` | `server` | `bc:24:11:28:ab:f5` | `10.11.11.205` | Sí | Servidor Elasticsearch + Kibana + Web NOC de este trabajo |
| `web-db-dmz` | `server` | `bc:24:11:2d:e0:c6` | `10.30.30.10` | Sí | Servidor BD en `VLAN 30` |
| `weather-web-dmz` | `server` | `bc:24:11:a2:6c:8d` | `10.30.30.20` | Sí | Servidor web público en `VLAN 30` (blanco de escaneos externos `:21`, `:30005`) |

### 2.4 Cámaras (`VLAN 20`), IoT (`VLAN 105`) y Clientes VPN Remotos
* **`VLAN 20` Cámaras (3 dispositivos):** `camera-front` (`192.168.20.2`), `camera-tapo-1` (`192.168.20.3`), `camera-tapo-2` (`192.168.20.4`). Todas capturadas al cruzar hacia `nvr-agentdvr` (`10.11.11.18`, `VLAN 11`).
* **`VLAN 105` IoT (41 dispositivos):** controlador `homeassistant-iot` (`192.168.105.25`), `smart-appliance-1` (`.44`), `tapo-led-strip-1` (`.47`, tira LED Tapo L900), `phone-1-iot-mac` (`.51`), y 37 sensores/enchufes/actuadores Wi-Fi (`iot-tuya-01..17`, `iot-lifeaiot-01..13`, `iot-lwip-01..05`, `iot-esp-01`, `iot-mqtt-01`). Todos capturados en comunicaciones cloud, NTP, DNS y hacia `homeassistant-iot`.
* **Sitio remoto WireGuard (`10.15.15.0/24`):** `zaragoza-vpn-client` (`10.15.15.100`) y clientes internos alcanzables por el túnel (`10.15.15.26`, `10.15.15.33`), visibles cuando su tráfico entra/sale por `wg-gateway` (`10.11.11.4`).

---

## 3. Análisis de Puntos Ciegos (*Gaps*) Confirmados

1. **Duplicación ×2 en *Port Mirroring* de todos los puertos:** Al espejar **todos** los puertos de `SG2218` (en lugar de únicamente el puerto del router `ER605`), un mismo paquete inter-VLAN o transitado entre puertos del switch entra por un puerto y sale por otro hacia el siguiente salto, generando dos tramas espejo idénticas o invertidas en `mirror0`. Impacto medido:
   * En `traffic.csv` / `home-traffic`: el agregado bruto marca `552.21 GB`, mientras que la suma de conexiones únicas reconstruidas por Zeek es `542.98 GB` (`257.20 GB` Internet + `285.78 GB` interno), y dentro del volumen bruto hay paquetes duplicados que explican además **18,185,938 alertas de ruido `SURICATA STREAM`** (`lastack` / retransmisiones aparentes).
   * Mitigación aplicada: filtrado de `SURICATA STREAM` en Elastic y análisis separado por dirección (`outbound` / `inbound` vs `internal`) en Zeek y DuckDB.
2. **IPv6:** No supone un punto ciego porque el ISP (**O2**) solo entrega IPv4 público y la red local opera en IPv4 (no se registraron flujos de salida IPv6).
3. **DNS cifrado (DoT y DoH) y bypass del resolvedor local (`10.11.11.3`):** Aunque DHCP anuncia `10.11.11.3` (Pi-hole), varios dispositivos eludieron el DNS local usando:
   * **DoT (`TCP/853`):** `tv-living-room` (`192.168.0.125`, `1,107` conexiones a `1.1.1.1`), `music-assistant` (`10.11.11.16`, `1,042` a `1.1.1.1` + `994` a `1.0.0.1`) y `tablet-2` (`192.168.0.130`, `187` a `1.1.1.1`).
   * **DoH (`TCP/443` a `1.1.1.1` / `dns.google`):** `phone-3` (`192.168.0.127`), `phone-2` (`192.168.0.102`), navegadores Chromium (`chrome.cloudflare-dns.com`).
   * **UDP/53 directo a `1.1.1.1`:** `music-assistant` (`4,543` conns) y varios dispositivos IoT (`192.168.105.*`). En DoT/DoH no vemos el dominio consultado, solo el destino IP/SNI del servidor DNS.
4. **Cifrado de carga útil (TLS 1.2/1.3 y RTMP/RTSP cifrado):** Vemos metadatos (`SNI`, certificados X.509, tamaño y duración), nunca el contenido HTTP/payload bajo HTTPS ni el contenido cifrado externo del túnel WireGuard entre hogares.
5. **MAC aleatorias (*Private Wi-Fi Address*) y MACs compartidas:** Móviles (`phone-2`, `phone-3`, `phone-4`, `tablet-2`, `laptop-4`) presentan bit *locally administered* (`x2/x6/xA/xE`), lo que impide identificar fabricante por OUI y obliga a cruzar evidencia DHCP/SNI. Adicionalmente, `phone-1` usa dos MACs distintas entre `VLAN 1` y `VLAN 105`, y `wg-gateway` comparte MAC en los paquetes descifrados asignados a `10.15.15.100`.
6. **Tráfico fuera de casa y protocolos no IP:** Datos móviles 4G/5G cuando los teléfonos salen del Wi-Fi y protocolos domóticos locales no IP (Zigbee/Thread/BLE antes de llegar a `homeassistant-iot`).
