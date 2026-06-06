# IDS Testing Guide

## Unit And API Tests

~~~bash
pip install -r requirements.txt
pytest -q
~~~

## Detector Smoke Test

~~~bash
python -c "from ids.detector import DetectionEngine; print(DetectionEngine().analyze({'src_ip':'10.0.0.1','dst_ip':'10.0.0.2','protocol':'TCP','dst_port':23}))"
~~~

## API Smoke Test

Start the app:

~~~bash
python app.py
~~~

In another terminal:

~~~bash
curl http://localhost:5000/api/health
curl -X POST http://localhost:5000/api/simulate
curl http://localhost:5000/api/alerts
~~~

## Packet Capture Check

Run packet capture only on interfaces you are authorized to monitor.

~~~bash
python -m ids.sniffer --count 25 --filter "ip"
~~~
