import time
import collections

class AnomalyDetector:
    def __init__(self, port_scan_threshold=10, packet_count_threshold=100, window_size=10):
        self.port_scan_threshold = port_scan_threshold
        self.packet_count_threshold = packet_count_threshold
        self.window_size = window_size
        
        # Tracking states
        self.ip_port_history = collections.defaultdict(set)
        self.ip_packet_counts = collections.defaultdict(int)
        self.last_reset_time = time.time()

    def reset_stats_if_needed(self):
        """Reset statistics periodically based on window size."""
        current_time = time.time()
        if current_time - self.last_reset_time > self.window_size:
            self.ip_port_history.clear()
            self.ip_packet_counts.clear()
            self.last_reset_time = current_time

    def analyze_packet(self, src_ip, dst_port):
        """
        Analyze a single packet event.
        Returns a list of alerts if anomalies are detected.
        """
        self.reset_stats_if_needed()
        alerts = []

        # 1. Track port scan attempts
        self.ip_port_history[src_ip].add(dst_port)
        if len(self.ip_port_history[src_ip]) > self.port_scan_threshold:
            alerts.append(f"[ALERT] Potential Port Scan detected from {src_ip}! (Unique ports: {len(self.ip_port_history[src_ip])})")

        # 2. Track high packet volume (Simple DDoS/Flooding indicator)
        self.ip_packet_counts[src_ip] += 1
        if self.ip_packet_counts[src_ip] > self.packet_count_threshold:
            alerts.append(f"[ALERT] High traffic volume detected from {src_ip}! (Packets: {self.ip_packet_counts[src_ip]} in {self.window_size}s)")

        return alerts
