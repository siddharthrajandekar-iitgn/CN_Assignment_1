import logging
import argparse
import socket
import struct
from dnslib import DNSRecord, DNSHeader, DNSQuestion, RR, QTYPE, A
from pathlib import Path
from typing import Dict, List, Tuple, Optional
from threading import Thread



rules = {
  "ip_pool": [
    "192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.4", "192.168.1.5",
    "192.168.1.6", "192.168.1.7", "192.168.1.8", "192.168.1.9", "192.168.1.10",
    "192.168.1.11", "192.168.1.12", "192.168.1.13", "192.168.1.14", "192.168.1.15"
  ],
  "timestamp_rules": {
    "time_based_routing": {
      "morning": {
        "time_range": "04:00-11:59",
        "hash_mod": 5,
        "ip_pool_start": 0,
        "description": "Morning traffic routed to first 5 IPs"
      },
      "afternoon": {
        "time_range": "12:00-19:59",
        "hash_mod": 5,
        "ip_pool_start": 5,
        "description": "Afternoon traffic routed to middle 5 IPs"
      },
      "night": {
        "time_range": "20:00-03:59",
        "hash_mod": 5,
        "ip_pool_start": 10,
        "description": "Night traffic routed to last 5 IPs"
      }
    }
  }
}



"""
header parser
Parse and validate the 8-byte HHMMSSID header.
"""


logger = logging.getLogger(__name__)

def validate_header(header: str) -> bool:
    if not isinstance(header, str):
        return False
    if len(header) != 8 or not header.isdigit():
        return False
    hh = int(header[0:2])
    mm = int(header[2:4])
    ss = int(header[4:6])
    if not (0 <= hh <= 23 and 0 <= mm <= 59 and 0 <= ss <= 59):
        return False
    return True

def parse_custom_header(header: str) -> Dict[str, int]:
    """
    Returns dict: {hour, minute, second, id_int}
    Raises ValueError on invalid header.
    """
    if not validate_header(header):
        raise ValueError("Invalid header format")
    return {
        "hour": int(header[0:2]),
        "minute": int(header[2:4]),
        "second": int(header[4:6]),
        "id_int": int(header[6:8])
    }


# select IP according to timestamp_rules.time_based_routing.


def determine_time_slot(hour: int) -> str:
    """
    Return one of 'morning', 'afternoon', 'night' according to rules defined earlier.
    """
    if 4 <= hour <= 11:
        return "morning"
    if 12 <= hour <= 19:
        return "afternoon"
    # else night (includes 20..23 and 0..3)
    return "night"

def select_ip_from_rules(header_fields: Dict[str, int], rules: Dict, ip_pool: List[str]) -> str:
    """
    Implements:
      offset = id_int % 5
      pool_index = ip_pool_start + offset
    and returns ip_pool[pool_index].
    """
    hour = header_fields["hour"]
    id_int = header_fields["id_int"]
    slot = determine_time_slot(hour)
    rule_slot = rules["timestamp_rules"]["time_based_routing"][slot]
    ip_pool_start = int(rule_slot["ip_pool_start"])
    hash_mod = int(rule_slot.get("hash_mod", 5))
    offset = id_int % hash_mod
    pool_index = ip_pool_start + offset
    if pool_index < 0 or pool_index >= len(ip_pool):
        raise IndexError("Computed pool_index out of range")
    selected_ip = ip_pool[pool_index]
    logger.debug("Header hour=%d id=%d slot=%s start=%d offset=%d -> pool_index=%d ip=%s",
                 hour, id_int, slot, ip_pool_start, offset, pool_index, selected_ip)
    return selected_ip



# Build DNS responses using dnslib and forward queries to upstream when needed.

UPSTREAM_DNS = ("8.8.8.8", 53)
DEFAULT_TTL = 300

def build_a_response(query_bytes: bytes, resolved_ip: str) -> bytes:
    """
    Build a DNS response with one A record pointing to resolved_ip.
    Preserve ID and question from the incoming query.
    """
    req = DNSRecord.parse(query_bytes)
    qname = req.q.qname
    qtype = req.q.qtype
    # build response header: id same as request, QR=1, RA=1
    resp = DNSRecord(DNSHeader(id=req.header.id, qr=1, aa=1, ra=1), q=DNSQuestion(qname, qtype))
    # Add A record only if query asks for A or ANY
    if qtype in (QTYPE.A, QTYPE.ANY):
        resp.add_answer(RR(rname=qname, rtype=QTYPE.A, rclass=1, ttl=DEFAULT_TTL, rdata=A(resolved_ip)))
    return resp.pack()

def forward_dns_query(query_bytes: bytes, upstream: tuple = UPSTREAM_DNS, timeout: float = 3.0) -> bytes:
    """
    Forward raw DNS query bytes to upstream via UDP and return response bytes.
    If UDP fails, returns a minimal SERVFAIL response constructed locally.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(query_bytes, upstream)
            data, _ = s.recvfrom(4096)
            return data
    except Exception:
        logger.exception("Upstream forward failed; returning SERVFAIL")
        # Build a SERVFAIL response using dnslib as a fallback
        try:
            req = DNSRecord.parse(query_bytes)
            resp = DNSRecord(DNSHeader(id=req.header.id, qr=1, ra=1, rcode=2), q=req.q)
            return resp.pack()
        except Exception:
            # As a last resort, return empty bytes
            return b""



# Server network code to accept connections, parse framed messages, and respond.

LENGTH_PREFIX_SIZE = 4
HEADER_SIZE = 8

logger = logging.getLogger(__name__)

def recvall(sock: socket.socket, n: int) -> bytes:
    data = bytearray()
    while len(data) < n:
        packet = sock.recv(n - len(data))
        if not packet:
            break
        data.extend(packet)
    return bytes(data)

def parse_client_message(body: bytes) -> Tuple[str, bytes]:
    """
    body already is the body after length prefix.
    Returns (header_str, dns_query_bytes)
    """
    if len(body) < HEADER_SIZE:
        raise ValueError("Client body too short")
    header = body[:HEADER_SIZE].decode('ascii', errors='replace')
    dns_query = body[HEADER_SIZE:]
    return header, dns_query

def build_response_bytes(header_str: str, dns_response_bytes: bytes) -> bytes:
    body = header_str.encode('ascii') + dns_response_bytes
    length_prefix = struct.pack("!I", len(body))
    return length_prefix + body

def handle_connection(conn: socket.socket, addr: Tuple[str, int], rules: dict, ip_pool: list):
    logger.info("Connection from %s", addr)
    try:
        # Read length prefix
        length_prefix = recvall(conn, LENGTH_PREFIX_SIZE)
        if not length_prefix or len(length_prefix) < LENGTH_PREFIX_SIZE:
            logger.warning("No length prefix from %s", addr)
            return
        body_len = struct.unpack("!I", length_prefix)[0]
        body = recvall(conn, body_len)
        header_str, dns_query_bytes = parse_client_message(body)
        logger.info("Received header=%s from %s", header_str, addr)
        use_forward = False
        try:
            header_fields = parse_custom_header(header_str)
        except Exception:
            logger.exception("Invalid header; will forward to upstream")
            use_forward = True

        # Determine response: if query asks for A -> craft, else forward
        try:
            from dnslib import DNSRecord
            req = DNSRecord.parse(dns_query_bytes)
            qtype = req.q.qtype
            domain = str(req.q.qname).rstrip('.')
        except Exception:
            logger.exception("Failed to parse DNS query; will forward")
            use_forward = True
            qtype = None
            domain = ""

        dns_response = b""
        if not use_forward and qtype in (1,):  # QTYPE 1 == A
            selected_ip = select_ip_from_rules(header_fields, rules, ip_pool)
            dns_response = build_a_response(dns_query_bytes, selected_ip)
            logger.info("Crafted A response for %s -> %s", domain, selected_ip)
        else:
            dns_response = forward_dns_query(dns_query_bytes)
            logger.info("Forwarded query for %s to upstream", domain)

        resp_bytes = build_response_bytes(header_str, dns_response)
        conn.sendall(resp_bytes)
    except Exception:
        logger.exception("Error handling connection from %s", addr)
    finally:
        try:
            conn.close()
        except Exception:
            pass

def start_server(host: str, port: int, rules_path: str):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    ip_pool = rules.get("ip_pool")
    if not ip_pool:
        raise ValueError("ip_pool not found in rules")
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind((host, port))
    sock.listen(50)
    logger.info("Server listening on %s:%d", host, port)
    try:
        while True:
            conn, addr = sock.accept()
            t = Thread(target=handle_connection, args=(conn, addr, rules, ip_pool), daemon=True)
            t.start()
    finally:
        sock.close()


# Start the DNS rules-based server.

def main():
   # args = parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    start_server("127.0.0.1", 53535, rules)

if __name__ == "__main__":
    main()
