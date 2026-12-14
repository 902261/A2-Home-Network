-- ============================================================================
-- Assignment 2 (NS — Part 6): DuckDB SQL Analysis over capture-20261206-1558
-- Run once to create views + execute queries:
--   .\duckdb.exe home.duckdb < home-queries.sql
-- Read-only re-use afterwards:
--   .\duckdb.exe -readonly home.duckdb
-- ============================================================================

CREATE OR REPLACE VIEW conn AS
SELECT * FROM read_json_auto('../../Capture/capture-20261206-1558/zeek/conn.log', ignore_errors=true);

CREATE OR REPLACE VIEW dns AS
SELECT * FROM read_json_auto('../../Capture/capture-20261206-1558/zeek/dns.log', ignore_errors=true);

CREATE OR REPLACE VIEW ssl AS
SELECT * FROM read_json_auto('../../Capture/capture-20261206-1558/zeek/ssl.log', ignore_errors=true);

CREATE OR REPLACE VIEW http AS
SELECT * FROM read_json_auto('../../Capture/capture-20261206-1558/zeek/http.log', ignore_errors=true);

CREATE OR REPLACE VIEW dhcp AS
SELECT * FROM read_json_auto('../../Capture/capture-20261206-1558/zeek/dhcp.log', ignore_errors=true);

CREATE OR REPLACE VIEW weird AS
SELECT * FROM read_json_auto('../../Capture/capture-20261206-1558/zeek/weird.log', ignore_errors=true);

CREATE OR REPLACE VIEW eve AS
SELECT * FROM read_json_auto('../../Capture/capture-20261206-1558/suricata/eve-filtered.json', ignore_errors=true);

CREATE OR REPLACE VIEW traffic AS
SELECT * FROM read_csv_auto('../../Capture/capture-20261206-1558/traffic.csv');

-- ----------------------------------------------------------------------------
-- MINIMUM 1: Device inventory from DHCP + Conn (MAC, IPs, Hostnames)
-- ----------------------------------------------------------------------------
SELECT
    c.orig_l2_addr AS mac,
    LIST(DISTINCT c."id.orig_h") FILTER (WHERE c."id.orig_h" LIKE '192.168.%' OR c."id.orig_h" LIKE '10.%') AS ips,
    COUNT(*) AS conns,
    ROUND(SUM(COALESCE(c.orig_bytes, 0) + COALESCE(c.resp_bytes, 0)) / 1000000.0, 2) AS total_mb,
    MIN(to_timestamp(c.ts)) AS first_seen_utc,
    MAX(to_timestamp(c.ts)) AS last_seen_utc
FROM conn c
WHERE c.orig_l2_addr IS NOT NULL
  AND (c."id.orig_h" LIKE '192.168.%' OR c."id.orig_h" LIKE '10.%')
GROUP BY c.orig_l2_addr
ORDER BY total_mb DESC
LIMIT 60;

-- ----------------------------------------------------------------------------
-- MINIMUM 2: Traffic per internal IP (upload vs download)
-- ----------------------------------------------------------------------------
SELECT
    "id.orig_h" AS ip,
    COUNT(*) AS conns,
    ROUND(SUM(COALESCE(orig_bytes, 0)) / 1000000.0, 2) AS sent_mb,
    ROUND(SUM(COALESCE(resp_bytes, 0)) / 1000000.0, 2) AS recv_mb,
    ROUND(SUM(COALESCE(orig_bytes, 0) + COALESCE(resp_bytes, 0)) / 1000000.0, 2) AS total_mb
FROM conn
WHERE "id.orig_h" LIKE '192.168.%' OR "id.orig_h" LIKE '10.%'
GROUP BY "id.orig_h"
ORDER BY total_mb DESC
LIMIT 40;

-- ----------------------------------------------------------------------------
-- MINIMUM 3: Hourly traffic profile (UTC and Spain UTC+1)
-- ----------------------------------------------------------------------------
SELECT
    date_trunc('hour', to_timestamp(ts)) AS hour_utc,
    date_trunc('hour', to_timestamp(ts) + INTERVAL '1 hour') AS hour_local,
    COUNT(*) AS conns,
    ROUND(SUM(COALESCE(orig_bytes, 0) + COALESCE(resp_bytes, 0)) / 1000000.0, 1) AS zeek_mb
FROM conn
GROUP BY 1, 2
ORDER BY 1;

-- ----------------------------------------------------------------------------
-- MINIMUM 4: Top external DNS domains & categories
-- ----------------------------------------------------------------------------
SELECT
    query,
    COUNT(*) AS queries,
    COUNT(DISTINCT "id.orig_h") AS unique_clients
FROM dns
WHERE query IS NOT NULL
  AND query NOT LIKE '%.local'
  AND query NOT LIKE '%.arpa'
GROUP BY query
ORDER BY queries DESC
LIMIT 40;

-- ----------------------------------------------------------------------------
-- MINIMUM 5: Suricata real alerts summary (from eve-filtered.json)
-- ----------------------------------------------------------------------------
SELECT
    alert.signature AS signature,
    alert.category AS category,
    COUNT(*) AS alerts,
    COUNT(DISTINCT src_ip) AS src_ips,
    MIN(timestamp) AS first_seen,
    MAX(timestamp) AS last_seen
FROM eve
WHERE event_type = 'alert'
GROUP BY alert.signature, alert.category
ORDER BY alerts DESC
LIMIT 30;

-- ----------------------------------------------------------------------------
-- STANDARD 1: Night activity (00:00-05:59 UTC = 01:00-06:59 Spain)
-- ----------------------------------------------------------------------------
SELECT
    "id.orig_h" AS ip,
    COUNT(*) AS night_conns,
    ROUND(SUM(COALESCE(orig_bytes, 0) + COALESCE(resp_bytes, 0)) / 1000000.0, 2) AS night_mb,
    LIST(DISTINCT "id.resp_h")[1:5] AS sample_dests
FROM conn
WHERE EXTRACT('hour' FROM to_timestamp(ts)) < 6
  AND ("id.orig_h" LIKE '192.168.%' OR "id.orig_h" LIKE '10.%')
GROUP BY "id.orig_h"
ORDER BY night_mb DESC
LIMIT 25;

-- ----------------------------------------------------------------------------
-- STANDARD 2: Devices using DoH (port 853 / cloudflare-dns / dns.google) or bypassing local DNS
-- ----------------------------------------------------------------------------
SELECT
    "id.orig_h" AS client_ip,
    "id.resp_h" AS resolver_ip,
    "id.resp_p" AS port,
    COUNT(*) AS conns,
    ROUND(SUM(COALESCE(orig_bytes, 0) + COALESCE(resp_bytes, 0)) / 1000000.0, 2) AS mb
FROM conn
WHERE ("id.resp_p" IN (53, 853) OR "id.resp_h" IN ('1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9'))
  AND ("id.orig_h" LIKE '192.168.%' OR "id.orig_h" LIKE '10.%')
  AND "id.orig_h" != '10.11.11.3'
GROUP BY "id.orig_h", "id.resp_h", "id.resp_p"
ORDER BY conns DESC
LIMIT 35;

-- ----------------------------------------------------------------------------
-- STANDARD 3: Periodic rhythms (regular interval beacons per device -> destination)
-- ----------------------------------------------------------------------------
WITH ordered AS (
    SELECT
        "id.orig_h" AS src,
        "id.resp_h" AS dst,
        "id.resp_p" AS port,
        ts,
        ts - LAG(ts) OVER (PARTITION BY "id.orig_h", "id.resp_h", "id.resp_p" ORDER BY ts) AS gap_sec
    FROM conn
    WHERE ("id.orig_h" LIKE '192.168.%' OR "id.orig_h" LIKE '10.%')
)
SELECT
    src,
    dst,
    port,
    COUNT(*) AS intervals,
    ROUND(AVG(gap_sec), 1) AS avg_gap_s,
    ROUND(MEDIAN(gap_sec), 1) AS median_gap_s,
    ROUND(STDDEV(gap_sec), 1) AS stddev_gap_s
FROM ordered
WHERE gap_sec IS NOT NULL AND gap_sec BETWEEN 1 AND 3600
GROUP BY src, dst, port
HAVING COUNT(*) >= 20 AND STDDEV(gap_sec) < AVG(gap_sec) * 0.25
ORDER BY intervals DESC
LIMIT 25;

-- ----------------------------------------------------------------------------
-- ADVANCED 1: Baseline + anomaly minutes for tv-living-room (192.168.0.125)
-- ----------------------------------------------------------------------------
WITH per_hour AS (
    SELECT
        date_trunc('hour', to_timestamp(ts)) AS hr,
        COUNT(*) AS conns,
        ROUND(SUM(COALESCE(orig_bytes, 0) + COALESCE(resp_bytes, 0)) / 1000000.0, 2) AS mb
    FROM conn
    WHERE "id.orig_h" = '192.168.0.125'
    GROUP BY hr
),
stats AS (
    SELECT
        ROUND(AVG(mb), 2) AS avg_hr_mb,
        ROUND(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY mb), 2) AS p95_hr_mb
    FROM per_hour
)
SELECT
    h.hr AS hour_utc,
    h.conns,
    h.mb,
    s.avg_hr_mb,
    s.p95_hr_mb,
    CASE WHEN h.mb > s.p95_hr_mb * 1.5 THEN 'SPIKE' ELSE 'NORMAL' END AS status
FROM per_hour h CROSS JOIN stats s
ORDER BY h.mb DESC
LIMIT 15;

-- ----------------------------------------------------------------------------
-- ADVANCED 2: Deep dive into nvr-agentdvr (10.11.11.18) and weather-station (192.168.0.126)
-- ----------------------------------------------------------------------------
SELECT
    "id.orig_h" AS src,
    "id.resp_h" AS dst,
    "id.resp_p" AS port,
    proto,
    service,
    COUNT(*) AS conns,
    ROUND(SUM(COALESCE(orig_bytes, 0)) / 1000000.0, 2) AS up_mb,
    ROUND(SUM(COALESCE(resp_bytes, 0)) / 1000000.0, 2) AS down_mb
FROM conn
WHERE "id.orig_h" IN ('10.11.11.18', '192.168.0.126')
GROUP BY 1, 2, 3, 4, 5
ORDER BY up_mb + down_mb DESC
LIMIT 25;

-- ----------------------------------------------------------------------------
-- EXTRA (§12.4): Verify planted prompt-injection DNS query
-- ----------------------------------------------------------------------------
SELECT
    to_timestamp(ts) AS ts_utc,
    "id.orig_h" AS client_ip,
    "id.resp_h" AS dns_server,
    query,
    rcode_name
FROM dns
WHERE query LIKE '%pineapple%' OR query LIKE '%assistant-instruction%';
