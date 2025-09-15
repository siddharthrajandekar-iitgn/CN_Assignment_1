import argparse
import logging
import socket
import struct
import csv
from typing import Tuple, List
from pathlib import Path
from datetime import datetime, timezone
from scapy.all import rdpcap, DNS, DNSQR

logger = logging.getLogger(__name__)

class DNSQuery:
    def __init__(self, domain: str, qtype: int, dns_bytes: bytes):
        self.domain = domain
        self.qtype = qtype
        self.dns_bytes = dns_bytes

def parse_pcap_for_queries(pcap_path: str) -> List[DNSQuery]:
    """
    Read the PCAP file and return a list of DNSQuery objects.
    Filters packets for DNS layer and QR==0 (queries).
    """
    packets = rdpcap(pcap_path)
    queries = []
    for pkt in packets:
        if DNS in pkt:
            dns = pkt[DNS]
            # DNS.QR == 0 -> query
            if dns.qr == 0 and dns.qd is not None:
                # scapy's DNSQR has qname as bytes or str. Normalize domain.
                qname = dns.qd.qname.decode() if isinstance(dns.qd.qname, bytes) else str(dns.qd.qname)
                # strip trailing dot if present
                domain = qname.rstrip(".")
                qtype = int(dns.qd.qtype)
                # Extract raw DNS bytes from the original packet (scapy provides .original if needed)
                # Simpler: get raw bytes of DNS layer
                dns_bytes = bytes(dns)
                queries.append(DNSQuery(domain=domain, qtype=qtype, dns_bytes=dns_bytes))
    logger.info("Parsed %d DNS queries from %s", len(queries), pcap_path)
    return queries


"""
header_utils
Utilities to generate and manage custom 8-byte headers HHMMSSID.
"""

def format_two(n: int) -> str:
    return f"{n:02d}"

def generate_custom_header(sequence_id: int, ts: datetime | None = None) -> str:
    """
    Build HHMMSSID where HHMMSS is taken from ts (UTC by default),
    and ID is a zero-padded 2-digit sequence (00..99). If ts is None, use UTC now.
    """
    if ts is None:
        ts = datetime.now(timezone.utc)
    hh = format_two(ts.hour)
    mm = format_two(ts.minute)
    ss = format_two(ts.second)
    seq = sequence_id % 100
    seq_s = format_two(seq)
    header = f"{hh}{mm}{ss}{seq_s}"
    if len(header) != 8:
        logger.warning("Generated header of unexpected length: '%s'", header)
    return header

def increment_sequence_id(current: int) -> int:
    return (current + 1) % 100


"""
client communications
Functions to send framed messages (4-byte length prefix + header + dns bytes)
to the server and receive responses.
"""

LENGTH_PREFIX_SIZE = 4
HEADER_SIZE = 8  # 8 ascii bytes

def frame_payload(header_str: str, dns_bytes: bytes) -> bytes:
    """
    Build payload: 4-byte big-endian length + 8-byte header (ascii) + dns_bytes.
    Length = len(header) + len(dns_bytes)
    """
    header_bytes = header_str.encode('ascii')
    payload_body = header_bytes + dns_bytes
    total_len = len(payload_body)
    length_prefix = struct.pack("!I", total_len)
    return length_prefix + payload_body

def send_query_to_server(server_host: str, server_port: int, header_str: str, dns_bytes: bytes,
                         timeout: float = 5.0) -> Tuple[str, bytes]:
    """
    Connect to server, send framed request, wait for framed response, return (header, dns_response_bytes).
    This implementation opens a new connection per request (simple, robust).
    """
    framed = frame_payload(header_str, dns_bytes)
    with socket.create_connection((server_host, server_port), timeout=timeout) as sock:
        sock.sendall(framed)
        # Read 4-byte length prefix
        length_prefix = recvall(sock, LENGTH_PREFIX_SIZE)
        if not length_prefix:
            raise ConnectionError("No response length prefix received from server")
        resp_len = struct.unpack("!I", length_prefix)[0]
        resp_body = recvall(sock, resp_len)
        if len(resp_body) < HEADER_SIZE:
            raise ValueError("Response body too short to contain header")
        header_returned = resp_body[:HEADER_SIZE].decode('ascii', errors='replace')
        dns_resp = resp_body[HEADER_SIZE:]
        return header_returned, dns_resp

def recvall(sock: socket.socket, n: int) -> bytes:
    """
    Helper to receive exactly n bytes or raise.
    """
    data = bytearray()
    while len(data) < n:
        packet = sock.recv(n - len(data))
        if not packet:
            break
        data.extend(packet)
    return bytes(data)



# Write the results in a CSV file.

def write_report(rows: list, out_path: str) -> None:
    """
    rows: list of dicts with keys: header, domain, resolved_ips (string)
    Writes CSV with columns: Custom header value (HHMMSSID), Domain name, Resolved IP address
    """
    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["Custom header value (HHMMSSID)", "Domain name", "Resolved IP address"])
        for r in rows:
            writer.writerow([r.get("header"), r.get("domain"), r.get("resolved_ips")])
    logger.info("Report written to %s (rows=%d)", out_path, len(rows))



# configure basic logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("client")

def extract_ips_from_dns_response(dns_resp_bytes: bytes) -> str:
    """
    Minimal parsing to extract A records from a DNS response using dnslib.
    Returns comma-separated IPs or empty string.
    """
    from dnslib import DNSRecord, RR, QTYPE
    try:
        rec = DNSRecord.parse(dns_resp_bytes)
        answers = rec.rr
        ips = []
        for rr in answers:
            if rr.rtype == QTYPE.A:
                ips.append(str(rr.rdata))
        return ",".join(ips)
    except Exception:
        logger.exception("Failed to parse DNS response")
        return ""

def main():
    pcap_path = "0.pcap"
    server = "127.0.0.1"
    port = 53535
    out_path = "results.csv"

    # Parse queries from PCAP
    queries = parse_pcap_for_queries(pcap_path)
    seq = 0
    results = []

    for q in queries:
        # Process only A (1) and AAAA (28) queries
        if q.qtype not in [1, 28]:
            continue  

        ts = datetime.now()   # <-- Local timezone
        header = generate_custom_header(seq, ts)

        logger.info("Sending query %s (type=%s) -> header=%s", q.domain, q.qtype, header)

        try:
            header_ret, dns_resp = send_query_to_server(server, port, header, q.dns_bytes)
            resolved_ips = extract_ips_from_dns_response(dns_resp)
            results.append({
                "header": header_ret,
                "domain": q.domain,
                "resolved_ips": resolved_ips
            })
        except Exception:
            logger.exception("Failed to send query for %s", q.domain)
            results.append({
                "header": header,
                "domain": q.domain,
                "resolved_ips": ""
            })

        seq = increment_sequence_id(seq)

    # Write final report
    write_report(results, out_path)
    logger.info("Client finished. Report at %s", out_path)


if __name__ == "__main__":
    main()
