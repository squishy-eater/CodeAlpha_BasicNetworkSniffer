
from scapy.all import IP, TCP, UDP, ICMP, sniff

# Verified home Wi-Fi interface
wifi_interface = r"\Device\NPF_{29B9687C-B545-43AD-BAC1-617DEC9254A1}"

# Your computer's home Wi-Fi IPv4 address
my_ip = "192.168.1.11"

print("\nSelected Wi-Fi interface:")
print(wifi_interface)

print("================================")
print("      BASIC NETWORK SNIFFER")
print("================================")


def analyze_packet(packet):

    if IP in packet:

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

        if TCP in packet:
            protocol = "TCP"
        elif UDP in packet:
            protocol = "UDP"
        elif ICMP in packet:
            protocol = "ICMP"
        else:
            protocol = "Other"

        print("\nPacket Information")
        print("------------------")
        print("Source IP:", source_ip)
        print("Destination IP:", destination_ip)
        print("Protocol:", protocol)

        if TCP in packet:
            print("Source Port:", packet[TCP].sport)
            print("Destination Port:", packet[TCP].dport)

        elif UDP in packet:
            print("Source Port:", packet[UDP].sport)
            print("Destination Port:", packet[UDP].dport)

        print("Packet Size:", len(packet), "bytes")

    else:
        print("\nNon-IP packet detected")


print("\nPacket analyzer is ready!")

# Create sample packets for testing
tcp_packet = (
    IP(src="192.0.2.10", dst="198.51.100.20")
    / TCP(sport=12345, dport=443)
)

udp_packet = (
    IP(src="192.0.2.11", dst="198.51.100.21")
    / UDP(sport=53000, dport=53)
)

icmp_packet = (
    IP(src="192.0.2.12", dst="198.51.100.22")
    / ICMP()
)

# Test all three protocols
print("\n========== TCP TEST ==========")
analyze_packet(tcp_packet)

print("\n========== UDP TEST ==========")
analyze_packet(udp_packet)

print("\n========== ICMP TEST ==========")
analyze_packet(icmp_packet)


# Live packet capture function
def start_live_capture():

    print("\nStarting live packet capture...")
    print("Maximum: 10 packets")
    print("Scope: Your computer's IP traffic only.")

    sniff(
        iface=wifi_interface,
        prn=analyze_packet,
        count=10,
        store=False,
        filter=f"ip and host {my_ip}"
    )


# Start the capture
if __name__ == "__main__":
    print("\nRunning offline packet tests...")

    test_packets = [
        IP(src="192.0.2.10", dst="198.51.100.20") / TCP(sport=12345, dport=443),
        IP(src="192.0.2.11", dst="198.51.100.21") / UDP(sport=53000, dport=53),
        IP(src="192.0.2.12", dst="198.51.100.22") / ICMP()
    ]

    for packet in test_packets:
        analyze_packet(packet)

    print("\nOffline tests completed!")

