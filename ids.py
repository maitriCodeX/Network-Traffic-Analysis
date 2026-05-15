import argparse
from scapy.all import sniff, rdpcap, IP, TCP, UDP, ICMP
from colorama import init, Fore

init(autoreset=True)

# Simple "Snort-like" rules
# Format: {"name": "Rule Name", "condition": lambda packet: boolean}

def is_syn_scan(packet):
    # Detect TCP SYN packets (often used in port scanning)
    if TCP in packet and packet[TCP].flags == 'S':
        return True
    return False

def is_large_icmp(packet):
    # Detect ICMP packets with large payloads (Ping of Death / Exfiltration anomaly)
    if ICMP in packet and len(packet) > 1000:
        return True
    return False

def is_suspicious_port(packet):
    # Detect traffic on suspicious ports (e.g., Telnet, SSH from unexpected sources, or malware ports)
    suspicious_ports = [23, 4444, 31337]
    if TCP in packet and (packet[TCP].dport in suspicious_ports or packet[TCP].sport in suspicious_ports):
        return True
    return False

RULES = [
    {"name": "Possible TCP SYN Scan", "condition": is_syn_scan, "severity": "MEDIUM"},
    {"name": "Large ICMP Payload (Anomaly)", "condition": is_large_icmp, "severity": "HIGH"},
    {"name": "Traffic on Suspicious Port", "condition": is_suspicious_port, "severity": "HIGH"}
]

def analyze_packet(packet):
    for rule in RULES:
        if rule["condition"](packet):
            src = packet[IP].src if IP in packet else "Unknown"
            dst = packet[IP].dst if IP in packet else "Unknown"
            
            color = Fore.YELLOW if rule["severity"] == "MEDIUM" else Fore.RED
            print(f"{color}[ALERT] {rule['name']} | Src: {src} -> Dst: {dst}")

def start_ids(interface=None, pcap_file=None):
    if pcap_file:
        print(f"[*] Analyzing PCAP file offline: {pcap_file}")
        packets = rdpcap(pcap_file)
        for packet in packets:
            analyze_packet(packet)
    else:
        print(f"[*] Starting live IDS sniffing on {interface or 'default interface'}...")
        sniff(iface=interface, prn=analyze_packet, store=False)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Simple IDS (like Snort)")
    parser.add_argument("-i", "--interface", help="Interface to listen on for live traffic")
    parser.add_argument("-r", "--read", help="PCAP file to read and analyze")
    
    args = parser.parse_args()
    
    start_ids(args.interface, args.read)
