# ============================================================
# Multi-Level Network Monitoring System - Real Data Backend
# ============================================================
# Run this first: pip install scapy watchdog psutil flask
# Then run: python network_monitor_server.py
# Then open browser: http://localhost:5000
# ============================================================

from flask import Flask, jsonify, send_from_directory
import psutil
import socket
import threading
import time
import os
import json
import sys
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from datetime import datetime
from collections import deque

# Try importing scapy - optional for packet capture
try:
    from scapy.all import sniff, IP, TCP, UDP, DNS
    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False
    print("[WARNING] Scapy not available - packet capture disabled. Run as Admin for packet capture.")

app = Flask(__name__)

# ============================================================
# SHARED REAL-TIME DATA STORE
# ============================================================

data_store = {
    "active_ips": [],
    "inactive_ips": [],
    "ports": {},
    "packets": deque(maxlen=50),
    "packet_counts": {"tcp": 0, "udp": 0, "dns": 0, "other": 0, "anomalies": 0},
    "pps": 0,
    "file_events": deque(maxlen=30),
    "file_counts": {"created": 0, "modified": 0, "deleted": 0, "renamed": 0},
    "file_rate": 0,
    "threats": [],
    "traffic_history": [0] * 30,
    "threat_history": [0] * 7,
    "proto_mix": {"TCP": 0, "UDP": 0, "DNS": 0, "Other": 0},
}

lock = threading.Lock()

# ============================================================
# MODULE 1: REAL NETWORK DISCOVERY
# ============================================================

def discover_network():
    print("[+] Starting Network Discovery...")
    while True:
        try:
            active = []
            inactive = []
            connections = psutil.net_connections()
            seen_ips = set()

            for conn in connections:
                if conn.raddr and conn.raddr.ip:
                    ip = conn.raddr.ip
                    if ip not in seen_ips and not ip.startswith("127.") and "::" not in ip:
                        seen_ips.add(ip)
                        try:
                            hostname = socket.gethostbyaddr(ip)[0]
                        except Exception:
                            hostname = "unknown"

                        # Measure latency via socket
                        start = time.time()
                        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        s.settimeout(0.5)
                        result = s.connect_ex((ip, 80))
                        latency = int((time.time() - start) * 1000)
                        s.close()

                        active.append({
                            "ip": ip,
                            "hostname": hostname[:20],
                            "latency": f"{latency}ms",
                            "status": "active",
                            "port": conn.raddr.port
                        })

            # Add local interfaces
            for iface, addrs in psutil.net_if_addrs().items():
                for addr in addrs:
                    if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                        if not any(x["ip"] == addr.address for x in active):
                            active.append({
                                "ip": addr.address,
                                "hostname": socket.gethostname(),
                                "latency": "0ms",
                                "status": "active",
                                "port": 0
                            })

            with lock:
                data_store["active_ips"] = active[:12]

        except Exception as e:
            print(f"[Network Discovery Error] {e}")

        time.sleep(15)


# ============================================================
# MODULE 2: REAL PORT SCANNING
# ============================================================

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
                3306, 3389, 5432, 8080, 8443, 9200, 6379, 27017]

def scan_ports():
    print("[+] Starting Port Scanner...")
    while True:
        try:
            host = "127.0.0.1"
            results = {}
            for port in COMMON_PORTS:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.3)
                result = s.connect_ex((host, port))
                if result == 0:
                    results[port] = "open"
                else:
                    results[port] = "closed"
                s.close()

            with lock:
                data_store["ports"] = results

        except Exception as e:
            print(f"[Port Scan Error] {e}")

        time.sleep(60)  # rescan every 60 seconds


# ============================================================
# MODULE 3 & 4: REAL PACKET CAPTURE + CLASSIFICATION
# ============================================================

pkt_count_window = []
pkt_window_start = time.time()


def handle_packet(pkt):
    global pkt_window_start, pkt_count_window

    try:
        now_ts = datetime.now().strftime("%H:%M:%S")
        proto = "Other"
        src = "unknown"
        dst = "unknown"
        size = len(pkt)
        is_anomaly = False

        if pkt.haslayer(IP):
            src = pkt[IP].src
            dst = pkt[IP].dst

        if pkt.haslayer(DNS):
            proto = "DNS"
        elif pkt.haslayer(TCP):
            proto = "TCP"
        elif pkt.haslayer(UDP):
            proto = "UDP"

        # Anomaly: private IP to private IP on suspicious ports
        suspicious_src = any(src.startswith(p) for p in ["10.", "192.168.", "172."])
        if proto == "TCP" and pkt.haslayer(TCP):
            dport = pkt[TCP].dport
            if dport in [4444, 1337, 31337, 6666, 9999]:
                is_anomaly = True

        pkt_entry = {
            "time": now_ts,
            "proto": proto,
            "src": src,
            "dst": dst,
            "size": size,
            "anomaly": is_anomaly
        }

        pkt_count_window.append(time.time())
        # Keep only last 10 seconds
        pkt_count_window = [t for t in pkt_count_window if time.time() - t <= 10]
        pps = len(pkt_count_window)

        # Anomaly: > 100 packets in 10 seconds
        if pps > 100:
            is_anomaly = True
            add_threat("HIGH", "Packet Flood Detected", f"{src} → {dst} | {pps} pkts/10s")

        with lock:
            data_store["packets"].appendleft(pkt_entry)
            data_store["pps"] = pps * 6  # extrapolate to per-minute
            data_store["packet_counts"][proto.lower() if proto.lower() in ["tcp","udp","dns"] else "other"] += 1
            if is_anomaly:
                data_store["packet_counts"]["anomalies"] += 1
            data_store["proto_mix"][proto if proto in data_store["proto_mix"] else "Other"] += 1
            # Update traffic history
            data_store["traffic_history"].pop(0)
            data_store["traffic_history"].append(pps * 6)

    except Exception as e:
        pass


def start_packet_capture():
    if not SCAPY_AVAILABLE:
        print("[!] Scapy unavailable - simulating packet data from real connections")
        simulate_packets_from_connections()
        return

    print("[+] Starting Packet Capture (requires Admin)...")
    try:
        sniff(prn=handle_packet, store=False, filter="ip")
    except Exception as e:
        print(f"[Packet Capture Error] {e} - falling back to connection monitoring")
        simulate_packets_from_connections()


def simulate_packets_from_connections():
    """Fallback: derive packet-like data from real active connections"""
    while True:
        try:
            conns = psutil.net_connections()
            for conn in conns:
                if conn.raddr and conn.status == "ESTABLISHED":
                    now_ts = datetime.now().strftime("%H:%M:%S")
                    proto = "TCP"
                    src = conn.laddr.ip if conn.laddr else "local"
                    dst = conn.raddr.ip if conn.raddr else "remote"
                    pkt_entry = {
                        "time": now_ts,
                        "proto": proto,
                        "src": src,
                        "dst": dst,
                        "size": 64,
                        "anomaly": False
                    }
                    with lock:
                        data_store["packets"].appendleft(pkt_entry)
                        data_store["packet_counts"]["tcp"] += 1
                        data_store["proto_mix"]["TCP"] += 1
                        data_store["pps"] = len(conns) * 2
                        data_store["traffic_history"].pop(0)
                        data_store["traffic_history"].append(len(conns) * 2)
            time.sleep(2)
        except Exception as e:
            time.sleep(2)


# ============================================================
# MODULE 5: REAL FILE SYSTEM MONITORING
# ============================================================

file_rate_window = []

def add_threat(severity, name, detail):
    with lock:
        # Avoid duplicate threats
        existing = [t["name"] for t in data_store["threats"]]
        if name not in existing:
            data_store["threats"].insert(0, {
                "sev": severity,
                "name": name,
                "detail": detail,
                "time": datetime.now().strftime("%H:%M:%S"),
                "type": "high" if severity == "HIGH" else "med" if severity == "MED" else "low"
            })
            data_store["threats"] = data_store["threats"][:10]
            # Update threat history
            data_store["threat_history"].pop(0)
            data_store["threat_history"].append(data_store["threat_history"][-1] + 1)


class RealFileMonitor(FileSystemEventHandler):
    def _record(self, event_type, path):
        global file_rate_window
        now_ts = datetime.now().strftime("%H:%M:%S")
        file_rate_window.append(time.time())
        file_rate_window = [t for t in file_rate_window if time.time() - t <= 10]
        rate = len(file_rate_window)

        entry = {
            "time": now_ts,
            "op": event_type,
            "path": path[-50:] if len(path) > 50 else path
        }

        with lock:
            data_store["file_events"].appendleft(entry)
            data_store["file_counts"][event_type.lower()] = \
                data_store["file_counts"].get(event_type.lower(), 0) + 1
            data_store["file_rate"] = rate

        if rate > 20:
            add_threat("MED", "Abnormal File Activity",
                       f"{path[:30]} — {rate} ops/10s (threshold: 20)")

    def on_created(self, event):
        if not event.is_directory:
            self._record("created", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self._record("modified", event.src_path)

    def on_deleted(self, event):
        self._record("deleted", event.src_path)

    def on_moved(self, event):
        self._record("renamed", event.src_path)


def start_file_monitor(path="."):
    print(f"[+] File monitoring: {os.path.abspath(path)}")
    handler = RealFileMonitor()
    observer = Observer()
    observer.schedule(handler, path=path, recursive=True)
    observer.start()
    return observer


# ============================================================
# MODULE 6: SYSTEM STATS (CPU/MEM)
# ============================================================

def collect_system_stats():
    while True:
        try:
            cpu = psutil.cpu_percent(interval=1)
            mem = psutil.virtual_memory().percent
            net = psutil.net_io_counters()
            with lock:
                data_store["cpu"] = cpu
                data_store["mem"] = mem
                data_store["bytes_sent"] = net.bytes_sent
                data_store["bytes_recv"] = net.bytes_recv
        except Exception:
            pass
        time.sleep(3)


# ============================================================
# FLASK API ENDPOINTS
# ============================================================

@app.route("/")
def index():
    return send_from_directory(".", "dashboard.html")

@app.route("/api/data")
def get_data():
    with lock:
        total_pkts = sum(data_store["packet_counts"].values())
        proto_mix = data_store["proto_mix"]
        total_proto = max(sum(proto_mix.values()), 1)

        return jsonify({
            "active_ips": list(data_store["active_ips"]),
            "ports": data_store["ports"],
            "packets": list(data_store["packets"])[:10],
            "packet_counts": dict(data_store["packet_counts"]),
            "pps": data_store["pps"],
            "file_events": list(data_store["file_events"])[:8],
            "file_counts": dict(data_store["file_counts"]),
            "file_rate": data_store["file_rate"],
            "threats": list(data_store["threats"]),
            "traffic_history": list(data_store["traffic_history"]),
            "threat_history": list(data_store["threat_history"]),
            "proto_pct": {
                "TCP":  round(proto_mix.get("TCP",0)  / total_proto * 100),
                "UDP":  round(proto_mix.get("UDP",0)  / total_proto * 100),
                "DNS":  round(proto_mix.get("DNS",0)  / total_proto * 100),
                "Other":round(proto_mix.get("Other",0)/ total_proto * 100),
            },
            "active_count": len(data_store["active_ips"]),
            "threat_count": len(data_store["threats"]),
            "total_file_events": sum(data_store["file_counts"].values()),
            "cpu": data_store.get("cpu", 0),
            "mem": data_store.get("mem", 0),
        })


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":
    print("=" * 55)
    print("  Multi-Level Network Monitoring System")
    print("=" * 55)

    monitor_path = input("Enter directory to monitor (press Enter for current): ").strip()
    if not monitor_path:
        monitor_path = "."
    if not os.path.exists(monitor_path):
        print(f"Path not found, using current directory.")
        monitor_path = "."

    # Start all monitoring threads
    threads = [
        threading.Thread(target=discover_network, daemon=True),
        threading.Thread(target=scan_ports, daemon=True),
        threading.Thread(target=start_packet_capture, daemon=True),
        threading.Thread(target=collect_system_stats, daemon=True),
    ]
    for t in threads:
        t.start()

    # File monitoring
    observer = start_file_monitor(monitor_path)

    print("\n[✓] All monitoring modules started")
    print("[✓] Open your browser at: http://localhost:5000\n")

    try:
        app.run(host="0.0.0.0", port=5000, debug=False, use_reloader=False)
    except KeyboardInterrupt:
        observer.stop()
        observer.join()
        print("\n[!] Monitoring stopped.")
