
import sys
import time
from queue import Queue, Empty, Full

from scapy.all import AsyncSniffer, IP, TCP

from flow_extractor import extract_flows
from detector import detect_bot
from event_logger import log_detection


# Configuration
IDLE_TIMEOUT = 5
MAX_FLOW_AGE = 60
MAX_FLOW_PACKETS = 4096

packet_queue = Queue(maxsize=10000)
active_flows = {}


# Capture live packets
def capture_packet(packet):

    try:
        packet_queue.put_nowait(packet)

    except Full:
        print("[WARNING] Packet queue full", flush=True)


# Process packets and group bidirectional flows
def process_packet(packet):

    if IP not in packet or TCP not in packet:
        return

    ip = packet[IP]
    tcp = packet[TCP]

    endpoints = sorted([
        (ip.src, tcp.sport),
        (ip.dst, tcp.dport)
    ])

    key = tuple(endpoints) + (6,)

    now = time.monotonic()

    if key not in active_flows:

        active_flows[key] = {
            "packets": [],
            "started": now,
            "last_seen": now
        }

    active_flows[key]["packets"].append(packet)

    active_flows[key]["last_seen"] = now


# Extract features and classify traffic
def classify_flow(packets, reason):

    df = extract_flows(packets)

    if df.empty:
        return

    predictions = detect_bot(df)

    df["Classification"] = predictions.map({
        True: "SUSPICIOUS",
        False: "NORMAL"
    })

    print("\n----- FLOW DETECTED -----")
    print("Finalization:", reason)
    print(df.to_string(index=False))

    # Save classification events for dashboard
    # and MTD alert integration
    log_detection(df)

    print("-------------------------", flush=True)


# Check completed or expired flows
def check_expired_flows():

    now = time.monotonic()

    for key in list(active_flows):

        flow = active_flows[key]

        if now - flow["last_seen"] >= IDLE_TIMEOUT:

            reason = "Idle timeout"

        elif now - flow["started"] >= MAX_FLOW_AGE:

            reason = "Maximum flow age"

        elif len(flow["packets"]) >= MAX_FLOW_PACKETS:

            reason = "Packet limit"

        else:
            continue

        classify_flow(flow["packets"], reason)

        del active_flows[key]


# Main live detection function
def main():

    iface = (
        sys.argv[1]
        if len(sys.argv) > 1
        else "h1-eth0"
    )

    print("======================================")
    print("REAL-TIME BOTNET DETECTION SYSTEM")
    print("======================================")

    sniffer = AsyncSniffer(
        iface=iface,
        filter="ip and tcp",
        prn=capture_packet,
        store=False,
        started_callback=lambda: print(
            "Monitoring interface:",
            iface,
            flush=True
        )
    )

    sniffer.start()

    try:

        while True:

            try:

                packet = packet_queue.get(timeout=0.5)

                process_packet(packet)

            except Empty:
                pass

            check_expired_flows()

    except KeyboardInterrupt:

        print("\nLive detector stopped.")

    finally:

        if sniffer.running:
            sniffer.stop()


# Program entry point
if __name__ == "__main__":

    main()

