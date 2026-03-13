import pytest
from detector import AnomalyDetector

def test_port_scan_detection():
    detector = AnomalyDetector(port_scan_threshold=3)
    alerts = []
    
    # Simulate scanning 4 different ports from same IP
    for port in [80, 443, 22, 21]:
        alerts.extend(detector.analyze_packet("192.168.1.1", port))
        
    assert any("Port Scan detected" in a for a in alerts)
    assert len(detector.ip_port_history["192.168.1.1"]) == 4

def test_flood_detection():
    detector = AnomalyDetector(packet_count_threshold=5)
    alerts = []
    
    # Simulate sending 6 packets from same IP
    for _ in range(6):
        alerts.extend(detector.analyze_packet("192.168.1.2", 80))
        
    assert any("High traffic volume detected" in a for a in alerts)

def test_reset_window():
    detector = AnomalyDetector(window_size=0.1) # Very small window
    detector.analyze_packet("1.1.1.1", 80)
    assert len(detector.ip_port_history) == 1
    
    import time
    time.sleep(0.2)
    
    detector.analyze_packet("2.2.2.2", 80)
    # The first IP should have been cleared due to window expiration
    assert "1.1.1.1" not in detector.ip_port_history
    assert len(detector.ip_port_history) == 1
