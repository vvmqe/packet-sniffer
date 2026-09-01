"""Uses scapy to sniff packets, IPv4 and IPv6"""


from scapy.all import sniff, IP, IPv6, TCP, UDP

# What is being sniffed
protocols = {1: 'ICMP', 4: 'IPv4', 6: 'TCP', 17: 'UDP'}
log_file = open("packets_log.txt", "a")

def handle_packet(packet):
    # IPv4
    if packet.haslayer(IP):
        src = packet[IP].src
        dst = packet[IP].dst
        proto = packet[IP].proto
        protocol_name = protocols.get(proto, str(proto))
        version = "IPv4"
    # IPv6
    elif packet.haslayer(IPv6):
        src = packet[IPv6].src
        dst = packet[IPv6].dst
        proto = packet[IPv6].nh
        protocol_name = protocols.get(proto, str(proto))
        version = "IPv6"

    # Anything that isn't IPv4/v6 ignored
    else:
        return

    sport = dport = None
    if packet.haslayer(TCP):
        sport = packet[TCP].sport
        dport = packet[TCP].dport
    elif packet.haslayer(UDP):
        sport = packet[UDP].sport
        dport = packet[UDP].dport

    line = (f"{version} | {src}:{sport} -> {dst}: {dport} | protocol {protocol_name}")
    print(line)
    log_file.write(line + "\n")
    log_file.flush()

sniff(prn=handle_packet)