# Network Traffic Analysis Toolkit

This project is a Python-based educational toolkit designed to help you understand the core concepts of packet sniffing, traffic analysis, and malware detection. It simulates the basic functionality of industry-standard tools like **tcpdump**, **Wireshark**, and **Snort** using the Python `scapy` library.

## What You Will Learn
1. **Packet Sniffing**: How to capture raw network traffic from a network interface.
2. **Traffic Analysis**: How to parse PCAP files, extract packet metadata, and generate statistics to find top talkers and protocols.
3. **Malware / Anomaly Detection**: How an Intrusion Detection System (IDS) inspects traffic against a set of rules to find malicious activity (like port scanning or data exfiltration).

## Prerequisites

1. **Python 3.x** installed.
2. **Administrator/Root Privileges**: Capturing live traffic usually requires elevated privileges.
   - *Windows*: You must install **Npcap** (usually installed alongside Wireshark) for `scapy` to be able to capture packets on Windows.
   - *Linux/macOS*: Run scripts with `sudo`.
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Tools Included

### 1. Packet Sniffer (`sniffer.py`)
Simulates the command-line packet analyzer **`tcpdump`**.
It allows you to capture live traffic on an interface, apply BPF (Berkeley Packet Filter) filters, and save the traffic to a `.pcap` file for offline analysis.

**Usage:**
```bash
# Capture 100 packets and save them to capture.pcap
python sniffer.py -c 100 -o capture.pcap

# Sniff on a specific interface and filter only TCP port 80 traffic
python sniffer.py -i eth0 -f "tcp port 80"
```

### 2. Traffic Analyzer (`analyzer.py`)
Simulates the statistical and analytical features of **`Wireshark`**.
It reads a `.pcap` file and generates a summary of the traffic, identifying the top IP addresses (top talkers), the protocols in use, and the most active ports. This is essential for spotting unusual traffic spikes or unexpected communication.

**Usage:**
```bash
# Analyze a previously captured PCAP file
python analyzer.py capture.pcap
```

### 3. Intrusion Detection System (`ids.py`)
Simulates a simplified version of **`Snort`**.
It applies predefined "rules" to either live traffic or a PCAP file to detect suspicious behavior.

**Current Rules Included:**
- **TCP SYN Scan**: Detects `SYN` packets without an established connection, commonly used by port scanners like `Nmap`.
- **Large ICMP Payload**: Detects overly large ping packets, which can indicate Ping of Death attacks or data exfiltration.
- **Suspicious Ports**: Alerts on traffic utilizing commonly exploited ports (e.g., Telnet on 23, or malware default ports like 4444).

**Usage:**
```bash
# Analyze live traffic on the default interface
python ids.py

# Analyze an existing PCAP file for malicious signatures
python ids.py -r capture.pcap
```
