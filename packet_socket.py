"""Uses socket and struct to sniff packets, a much more simpler version"""

import socket
import os
import struct

HOST = '0.0.0.0'

def main():
    if os.name == 'nt':
        sniffer_protocol = socket.IPPROTO_IP
    else:
        sniffer_protocol = socket.IPPROTO_ICMP

    # Creating raw socket
    sniff = socket.socket(socket.AF_INET, socket.SOCK_RAW, sniffer_protocol)
    sniff.bind((HOST, 0))

    sniff.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)

    print("[*] Listening...")

    try:
        while True:
            raw_data, addr = sniff.recvfrom(65535)
            protocol, src_ip, dst_ip = struct.unpack('!9xB2x4s4s', raw_data[:20])
            src_ip = socket.inet_ntoa(src_ip)
            dst_ip = socket.inet_ntoa(dst_ip)
            protocols = {1: 'ICMP', 4: 'IPv4', 6: 'TCP', 17: 'UDP'}
            protocol_name = protocols.get(protocol, str(protocol))
            print(f"Protocol {protocol_name}, Source {src_ip}, Dest {dst_ip} from {addr}")
    except KeyboardInterrupt:
        print("Stopped.")


if __name__ == '__main__':
    main()