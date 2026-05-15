import argparse
from scapy.all import sniff, wrpcap

def packet_handler(packet):
    print(f"Captured: {packet.summary()}")

def start_sniffer(interface, count, output_file, bpf_filter):
    print(f"[*] Starting sniffer on {interface or 'default interface'}...")
    print(f"[*] Capturing {count} packets...")
    if bpf_filter:
        print(f"[*] Filter: {bpf_filter}")
    
    # Prn specifies a function to run on each packet
    packets = sniff(iface=interface, count=count, filter=bpf_filter, prn=packet_handler)
    
    if output_file:
        wrpcap(output_file, packets)
        print(f"[*] Saved {len(packets)} packets to {output_file}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Packet Sniffer (like tcpdump)")
    parser.add_argument("-i", "--interface", help="Interface to sniff on (e.g., eth0, Wi-Fi)", required=False)
    parser.add_argument("-c", "--count", type=int, default=50, help="Number of packets to capture")
    parser.add_argument("-o", "--output", help="Output PCAP file name (e.g., capture.pcap)")
    parser.add_argument("-f", "--filter", help="BPF filter (e.g., 'tcp port 80')")
    
    args = parser.parse_args()
    start_sniffer(args.interface, args.count, args.output, args.filter)
