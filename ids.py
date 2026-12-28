
from scapy.all import sniff, IP, TCP, UDP
from collections import defaultdict
import time

# Store connection attempts from each IP address
connection_attempts = defaultdict(list)

# Detection settings
TIME_WINDOW = 10
ALERT_THRESHOLD = 10


# Function to analyze network packets
def analyze_packet(packet):

    if IP in packet:

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

        if TCP in packet:
            protocol = "TCP"
            destination_port = packet[TCP].dport

        elif UDP in packet:
            protocol = "UDP"
            destination_port = packet[UDP].dport

        else:
            protocol = "Other"
            destination_port = "-"

        current_time = time.time()

        # Record the packet time for this source IP
        connection_attempts[source_ip].append(current_time)

        # Keep only attempts from the last 10 seconds
        connection_attempts[source_ip] = [
            timestamp
            for timestamp in connection_attempts[source_ip]
            if current_time - timestamp <= TIME_WINDOW
        ]

        attempt_count = len(connection_attempts[source_ip])

        print("\n--- Network Activity ---")
        print("Source IP:", source_ip)
        print("Destination IP:", destination_ip)
        print("Protocol:", protocol)
        print("Destination Port:", destination_port)
        print("Attempts in last 10 seconds:", attempt_count)

        # Generate an alert if activity exceeds the threshold
        if attempt_count >= ALERT_THRESHOLD:
            print("\n!!! SECURITY ALERT !!!")
            print("Suspicious repeated traffic detected!")
            print("Source IP:", source_ip)
            print("Attempts:", attempt_count)


# Main program
print("======================================")
print("   CodeAlpha - Intrusion Detection System")
print("======================================")
print("Monitoring network traffic...")
print("Press Ctrl+C to stop.")

try:
    sniff(
        filter="ip",
        prn=analyze_packet,
        store=False
    )

except PermissionError:
    print("Permission denied. Run CMD as Administrator.")

except KeyboardInterrupt:
    print("\nIDS monitoring stopped.")

except Exception as error:
    print("Error:", error)
