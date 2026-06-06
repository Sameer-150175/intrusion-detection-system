# IDS API Documentation

## GET /api/health

Returns status and service name.

## GET /api/stats

Returns totals, severity counts, category counts, and top source IPs.

## GET /api/alerts

Query parameters:

- limit: maximum alerts to return

## GET /api/packets

Query parameters:

- limit: maximum packets to return

## POST /api/events

Accepts a normalized packet event.

~~~json
{
  "src_ip": "10.0.0.10",
  "dst_ip": "10.0.0.5",
  "protocol": "TCP",
  "src_port": 51111,
  "dst_port": 23,
  "length": 64,
  "flags": "S",
  "payload_preview": ""
}
~~~

## POST /api/simulate

Seeds safe demonstration events.

## GET /api/reports/export

Downloads a JSON report containing stats and alerts.
