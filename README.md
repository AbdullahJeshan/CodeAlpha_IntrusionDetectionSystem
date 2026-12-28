# CodeAlpha - Intrusion Detection System (IDS)

## Project Overview
This project is a basic Intrusion Detection System developed using Python and Scapy as part of the CodeAlpha Cyber Security Internship.

It monitors network traffic and detects repeated packet activity from source IP addresses within a specified time window.

## Features
- Captures live network packets.
- Identifies source and destination IP addresses.
- Detects TCP and UDP protocols.
- Displays destination port numbers.
- Counts packets from each source IP within a 10-second window.
- Generates a security alert when the packet count reaches the configured threshold.

## Technologies Used
- Python
- Scapy

## Installation

Install the required library:

```bash
pip install scapy
```

## How to Run

Run the program using:

```bash
python ids.py
```

Run Command Prompt or VS Code as Administrator if packet-capture permissions are required.

Press `Ctrl + C` to stop monitoring.

## Detection Settings

- Time Window: 10 seconds
- Alert Threshold: 10 packets

The system generates an alert when 10 or more packets from the same source IP are observed within the rolling 10-second window.

## Sample Output

See `ids_output.png` for an example of the program generating a security alert.

## Disclaimer
This project is developed for educational purposes as part of the CodeAlpha Cyber Security Internship. Only monitor networks and devices you own or have permission to monitor.
