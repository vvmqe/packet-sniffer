# Simple Packet Sniffers

Two minimal Python packet sniffers that print the protocol, source, and destination of the traffic they see. They are meant for learning how packets look on the wire, once at the raw-socket level and once with Scapy.

| File | Approach | Covers |
|------|----------|--------|
| `raw_sniffer.py` | Standard library only (`socket` + `struct`), parses the IPv4 header by hand | IPv4, ICMP only on macOS/Linux |
| `scapy_sniffer.py` | [Scapy](https://scapy.net/) | IPv4 and IPv6, TCP/UDP ports, logs to a file |

## Requirements

- Python 3.6+
- `scapy_sniffer.py` only: `pip install scapy`
- **Root/administrator privileges** for both (raw sockets and packet capture are restricted)

## Setup

```bash
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install scapy
```

## Usage

Both scripts need elevated privileges. With a virtual environment, `sudo python` often picks up the system Python instead of the venv, so call the venv's interpreter explicitly:

```bash
sudo ./venv/bin/python raw_sniffer.py
sudo ./venv/bin/python scapy_sniffer.py
```

Press `Ctrl+C` to stop. On Windows, run the terminal as Administrator. Scapy also needs [Npcap](https://npcap.com/) installed.

---

## `raw_sniffer.py` (socket + struct)

Opens a raw IPv4 socket, reads each packet, and unpacks the 20-byte IP header to pull out the protocol number and the source and destination addresses.

```
[*] Listening...
Protocol ICMP, Source 192.168.1.20, Dest 8.8.8.8 from ('192.168.1.20', 0)
```

### How it works

1. Creates a raw socket. On Windows it uses `IPPROTO_IP`; on macOS/Linux it uses `IPPROTO_ICMP`.
2. Binds to `0.0.0.0` and sets `IP_HDRINCL` so received packets include the IP header.
3. Reads up to 65535 bytes at a time and unpacks the first 20 bytes with the format `!9xB2x4s4s`:

   | Format | Meaning |
   |--------|---------|
   | `!` | network (big-endian) byte order |
   | `9x` | skip the first 9 bytes (version, length, ID, flags, TTL) |
   | `B` | protocol number (1 byte) |
   | `2x` | skip the header checksum |
   | `4s` `4s` | source and destination addresses |

4. Converts the addresses with `socket.inet_ntoa()` and maps the protocol number to a name (`1` ICMP, `4` IPv4, `6` TCP, `17` UDP; anything else is shown as a number).

### Limitations

- **On macOS and Linux it only captures ICMP** (for example `ping` traffic), because the socket is created with `IPPROTO_ICMP`. To see TCP or UDP you would need a different protocol or a packet-capture approach such as Scapy.
- **On Windows** capturing all traffic normally requires putting the socket in promiscuous mode (`ioctl` with `SIO_RCVALL`), which this script doesn't do, so you may see little or nothing.
- Only IPv4. IPv6 is not handled.
- Ports aren't parsed, and IP options are ignored (it assumes a 20-byte header).

---

## `scapy_sniffer.py` (Scapy)

Uses Scapy's `sniff()` to capture packets on the default interface, prints one line per IPv4 or IPv6 packet, and appends the same line to `packets_log.txt`.

```
IPv4 | 192.168.1.20:52144 -> 142.250.80.46:443 | protocol TCP
IPv6 | fe80::1:None -> ff02::fb:None | protocol UDP
```

### How it works

1. `sniff(prn=handle_packet)` calls `handle_packet` for each captured packet.
2. The handler checks for an IPv4 layer, then an IPv6 layer, and ignores everything else (for example ARP).
3. It reads the source, destination, and protocol number (`proto` for IPv4, `nh` for IPv6), then looks up the TCP or UDP ports if present.
4. It prints the line and writes it to `packets_log.txt` (append mode, flushed after every packet).

### Limitations and tips

- **Ports show as `None`** for protocols without ports, such as ICMP.
- For IPv6, the "next header" field can point to an extension header instead of the real protocol, so the protocol name may be wrong or shown as a number.
- By default `sniff()` keeps every packet in memory, so long runs use more and more RAM. Add `store=False` to avoid this:

  ```python
  sniff(prn=handle_packet, store=False)
  ```

- To capture on a specific interface, pass `iface`, for example `sniff(iface="en0", prn=handle_packet, store=False)`. List interfaces with `ifconfig` (macOS/Linux) or `ip a` (Linux).
- `packets_log.txt` is opened when the script starts and never explicitly closed; it is flushed after each write, so no data is lost on `Ctrl+C`.
- Only headers are logged, not payloads.

---

## Which one should I use?

- Use `raw_sniffer.py` to **learn** how an IP header is laid out and how `struct` unpacks binary data.
- Use `scapy_sniffer.py` for **anything practical**: it sees TCP, UDP, and IPv6 and gives you ports and a log file.

## Legal and ethical note

Only capture traffic on networks and devices you own or have explicit permission to monitor. Even header-only logs can reveal who is talking to whom.