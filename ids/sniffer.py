import argparse
from datetime import datetime

from .database import init_database, insert_alert, insert_packet
from .detector import DetectionEngine

def packet_to_event(packet):
    try:
        from scapy.layers.inet import IP, TCP, UDP
        from scapy.layers.dns import DNS, DNSQR
        from scapy.packet import Raw
    except ImportError as exc:
        raise RuntimeError("Scapy is required for packet sniffing. Install requirements.txt first.") from exc

    if IP not in packet:
        return None
    proto = "IP"
    src_port = dst_port = None
    flags = None
    if TCP in packet:
        proto = "TCP"
        src_port = int(packet[TCP].sport)
        dst_port = int(packet[TCP].dport)
        flags = str(packet[TCP].flags)
    elif UDP in packet:
        proto = "UDP"
        src_port = int(packet[UDP].sport)
        dst_port = int(packet[UDP].dport)
    if DNS in packet:
        proto = "DNS"

    payload_preview = ""
    if Raw in packet:
        payload_preview = bytes(packet[Raw].load[:160]).decode("utf-8", "ignore")
    elif DNSQR in packet:
        payload_preview = packet[DNSQR].qname.decode("utf-8", "ignore")

    return {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "src_ip": packet[IP].src,
        "dst_ip": packet[IP].dst,
        "protocol": proto,
        "src_port": src_port,
        "dst_port": dst_port,
        "length": len(packet),
        "flags": flags,
        "payload_preview": payload_preview
    }

def handle_event(event, engine, db_path=None):
    packet_id = insert_packet(event, db_path)
    alerts = engine.analyze(event)
    for alert in alerts:
        insert_alert(alert, packet_id, db_path)
    return packet_id, alerts

def run_sniffer(interface=None, count=0, bpf_filter="ip", db_path=None):
    try:
        from scapy.all import sniff
    except ImportError as exc:
        raise RuntimeError("Scapy is required for packet sniffing. Install requirements.txt first.") from exc

    init_database(db_path)
    engine = DetectionEngine()

    def on_packet(packet):
        event = packet_to_event(packet)
        if not event:
            return
        packet_id, alerts = handle_event(event, engine, db_path)
        if alerts:
            print("packet=" + str(packet_id) + " alerts=" + str(len(alerts)) + " src=" + str(event.get("src_ip")))

    sniff(iface=interface, filter=bpf_filter, prn=on_packet, store=False, count=count)

def main():
    parser = argparse.ArgumentParser(description="IDS packet sniffer")
    parser.add_argument("--interface", help="Network interface to monitor")
    parser.add_argument("--count", type=int, default=0, help="Packet count, 0 means continuous")
    parser.add_argument("--filter", default="ip", help="BPF filter")
    parser.add_argument("--db-path", help="SQLite database path")
    args = parser.parse_args()
    run_sniffer(interface=args.interface, count=args.count, bpf_filter=args.filter, db_path=args.db_path)

if __name__ == "__main__":
    main()
