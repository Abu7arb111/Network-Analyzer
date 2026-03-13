# AI-Powered Network Traffic Analyzer

## Overview
This is a professional-grade network security tool designed to monitor network traffic in real-time and detect potential security threats using anomaly detection logic. It is built for security researchers and network administrators to identify suspicious patterns such as port scanning and traffic flooding (DDoS indicators).

## Key Features
- **Real-time Packet Monitoring**: Captures and analyzes IP, TCP, and UDP traffic.
- **Port Scan Detection**: Identifies IPs attempting to connect to multiple unique ports within a small time window.
- **Traffic Flood Detection**: Monitors packet volume per IP to flag potential DDoS or flooding attacks.
- **Stateful Analysis**: Uses a time-windowed approach to maintain current threat levels without memory bloat.

## Technical Details
- **Language**: Python
- **Core Library**: `Scapy` (for packet manipulation and sniffing)
- **Concepts**: Anomaly detection, Cybersecurity, Systems Programming.

## Installation & Usage

### Prerequisites
- Python 3.x
- Root/Administrator privileges (required for packet sniffing)

### Setup
1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

2. Run the analyzer:
   ```bash
   sudo python3 analyzer.py
   ```

## Why this is on my resume
This project demonstrates my ability to:
1. Apply **Cybersecurity** principles (Detection & Response) in a practical tool.
2. Work with low-level network protocols and **systems programming** in Python.
3. Implement **AI Literacy** concepts through anomaly detection algorithms.
