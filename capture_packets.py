from scapy.all import sniff, wrpcap, IP, TCP, UDP
from datetime import datetime
from time import time

#Wi-Fi/Wi-Fi 2/Ethernet/
INTERFACE = "Wi-Fi"

# Output PCAP file
output_file = f"capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"

# Raw packets list
packets = []

# Flow storage
flows = {}   # key: 5-tuple, value: stats dict


def get_flow_key(pkt):
    """Return the 5-tuple flow key for TCP/UDP packets."""
    if IP not in pkt:
        return None

    proto = "TCP" if TCP in pkt else "UDP" if UDP in pkt else "OTHER"

    src = pkt[IP].src
    dst = pkt[IP].dst
    sport = pkt.sport if (TCP in pkt or UDP in pkt) else 0
    dport = pkt.dport if (TCP in pkt or UDP in pkt) else 0

    return (src, dst, sport, dport, proto)


def update_flow(pkt):
    """Create or update a flow entry."""
    key = get_flow_key(pkt)
    if key is None:
        return

    now = time()

    if key not in flows:
        flows[key] = {
            "packet_count": 0,
            "byte_count": 0,
            "first_seen": now,
            "last_seen": now,
        }

    f = flows[key]
    f["packet_count"] += 1
    f["byte_count"] += len(pkt)
    f["last_seen"] = now


def handle_packet(pkt):
    print(pkt.summary())

    # save raw packet for the PCAP
    packets.append(pkt)

    # update flow aggregator
    update_flow(pkt)


def main():
    print(f"Starting capture on interface: {INTERFACE}")
    print("Press CTRL+C to stop...\n")

    try:
        sniff(
            iface=INTERFACE,
            prn=handle_packet,
            store=False
        )
    except KeyboardInterrupt:
        print("\nStopping capture...")

    # Write packets to PCAP
    wrpcap(output_file, packets)
    print(f"Saved {len(packets)} packets to {output_file}")

    # Print summarized flow data
    print("\n=== Flow Summary ===")
    for key, stats in flows.items():
        src, dst, sport, dport, proto = key
        print(
            f"{proto} {src}:{sport} -> {dst}:{dport} | "
            f"Packets: {stats['packet_count']} | "
            f"Bytes: {stats['byte_count']} | "
            f"Duration: {stats['last_seen'] - stats['first_seen']:.3f}s"
        )


if __name__ == "__main__":
    main()
