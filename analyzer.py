import argparse
from collections import Counter
from scapy.all import rdpcap, IP, TCP, UDP

def analyze_pcap(file_path):
    print(f"[*] Loading PCAP file: {file_path}")
    try:
        packets = rdpcap(file_path)
    except Exception as e:
        print(f"[-] Error loading PCAP: {e}")
        return

    print(f"[*] Total packets: {len(packets)}")
    
    ip_counter = Counter()
    protocol_counter = Counter()
    port_counter = Counter()

    for packet in packets:
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            ip_counter[src_ip] += 1
            ip_counter[dst_ip] += 1
            
            if TCP in packet:
                protocol_counter["TCP"] += 1
                port_counter[packet[TCP].dport] += 1
                port_counter[packet[TCP].sport] += 1
            elif UDP in packet:
                protocol_counter["UDP"] += 1
                port_counter[packet[UDP].dport] += 1
                port_counter[packet[UDP].sport] += 1
            else:
                protocol_counter["Other"] += 1
                
    print("\n[+] Top 5 IP Addresses:")
    for ip, count in ip_counter.most_common(5):
        print(f"    {ip}: {count} packets")
        
    print("\n[+] Protocols:")
    for proto, count in protocol_counter.items():
        print(f"    {proto}: {count} packets")
        
    print("\n[+] Top 5 Ports:")
    for port, count in port_counter.most_common(5):
        print(f"    Port {port}: {count} times")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="PCAP Analyzer (like Wireshark)")
    parser.add_argument("pcap_file", help="Path to the PCAP file to analyze")
    args = parser.parse_args()
    
    analyze_pcap(args.pcap_file)
