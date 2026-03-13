from scapy.all import sniff, IP, TCP, UDP
from detector import AnomalyDetector
import sys

def packet_callback(packet):
    if IP in packet:
        src_ip = packet[IP].src
        dst_port = None
        
        if TCP in packet:
            dst_port = packet[TCP].dport
        elif UDP in packet:
            dst_port = packet[UDP].dport
            
        if dst_port:
            alerts = detector.analyze_packet(src_ip, dst_port)
            for alert in alerts:
                print(alert)

def main():
    print("--- AI-Powered Network Traffic Analyzer ---")
    print("Monitoring network traffic... Press Ctrl+C to stop.")
    
    try:
        # Sniff packets on the default interface
        sniff(prn=packet_callback, store=0)
    except PermissionError:
        print("[ERROR] Sniffing packets requires root/sudo privileges.")
        print("Please run with: sudo python3 analyzer.py")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\nStopping analyzer...")
        sys.exit(0)

if __name__ == "__main__":
    detector = AnomalyDetector()
    main()
