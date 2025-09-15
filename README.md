# DNS Resolver Project

This project implements a custom DNS resolver (client + server) in Python.  
The **client** parses DNS queries from a PCAP file, adds a custom 8-byte header (`HHMMSSID`) using the local timezone, sends the framed message to the **server**; the **server** applies time-based rules and returns a DNS response. The client collects the resolved IPs in a CSV file.

---

##  Requirements

Install the required Python libraries:

```bash
pip install scapy dnslib
```


##  How it works

- Client extracts DNS **A** and **AAAA** queries from `0.pcap`.
- Client generates an 8-byte custom header `HHMMSSID` where `HHMMSS` is local time and `ID` is a 2-digit sequence (00..99).
- Client frames the message as: `4-byte big-endian length` + `8-byte ASCII header` + `DNS wire bytes`, sends it over **TCP** to the server (default `127.0.0.1:53535`).
- Server parses the header, determines the time-slot (morning/afternoon/night), calculates an index using `ID % 5` plus `ip_pool_start`, and picks the IP from `ip_pool` in `rules.json`.
- Server builds a DNS response (A record for A queries) or forwards to upstream for other qtypes, prefixes the same 8-byte header and returns it framed with a 4-byte length prefix.
- Client receives the response, extracts resolved IP(s), and writes the CSV file.

---

## Running the code

1. First we need to start the server: run the python file in a dedicated terminal in VS Code:

```bash
python server.py
```
Now the server will start listening for queries on port 53535.

2. Next, we need to run the client to parse the pcap file and send the queries to the server.

3. Run `client.py` in another dedicated terminal in VS Code.
```bash
python client.py
```

## Output
Below is the output we got after parsing the pcap file and sending the queries to the server.

![Output](resolved_queries.png)

Note: The pcap file we used here is `0.pcap`. Since my roll number is `23110310`, the file is: `310 % 10 = 0`.
