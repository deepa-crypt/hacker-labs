# Networking Concepts - OSI, TCP/IP, Encapsulation & Telnet Protocol Report

| Field | Detail |
| :--- | :--- |
| **Platform** | TryHackMe |
| **Room / Challenge** | Networking Concepts |
| **Category** | Network Fundamentals / Protocol Analysis |
| **Difficulty** | Easy |
| **Tools** | `telnet` |
| **Artifacts** | Target HTTP service (`<TARGET_IP>:80`) |
| **Status** | Completed |

## Objective
Review core networking architectures (the 7-layer OSI model and 4-layer TCP/IP model), IPv4 addressing and validation rules, TCP/UDP transport mechanisms, data encapsulation units, and raw HTTP interaction over a `telnet` TCP connection.

## Lab Environment
- **Platform:** TryHackMe target machine (`<TARGET_IP>`) running a web server on TCP port `80`
- **Files provided:** Command-line `telnet` client
- **Constraints:** Live target IP replaced with placeholder; raw flag strings are redacted per TryHackMe publishing guidelines

## Background
Network communication relies on layered reference models to standardize how data is formatted, addressed, routed, and delivered across hosts. The theoretical **OSI (Open Systems Interconnection)** model defines seven distinct layers (Physical, Data Link, Network, Transport, Session, Presentation, Application), whereas the practical **TCP/IP** model consolidates them into four layers (Link, Internet, Transport, Application). As data moves down the stack, each layer wraps the payload in its own Protocol Data Unit (PDU)—known as segments (TCP), datagrams (UDP), packets (IP), and frames (Data Link/Wi-Fi). Because application protocols such as HTTP operate over plain-text TCP sockets, tools like `telnet` can connect directly to port `80` and issue raw HTTP requests to inspect server banners and responses.

## Investigation

### 1. OSI and TCP/IP Layer Architecture
- **Method:** Mapped protocol functions and layer groupings across the 7-layer ISO OSI model and the 4-layer DoD TCP/IP model.
- **Evidence:**
  - In the OSI model: Layer `4` (Transport) manages end-to-end communication between running applications; Layer `3` (Network) handles packet routing; Layer `6` (Presentation) handles application data encoding; and Layer `2` (Data Link) transfers data between hosts on the same network segment.
  - In the TCP/IP model: HTTP operates at the `Application Layer`, which consolidates `3` OSI layers (Session, Presentation, and Application — Layers 5, 6, and 7).
- **Result:** Confirmed the functional mapping between theoretical OSI layers and practical TCP/IP layers.

### 2. IPv4 Addressing, Transport Protocols, and Encapsulation
- **Method:** Evaluated RFC 1918 private IPv4 ranges, octet validity constraints (`0`–`255`), Layer 4 transport characteristics, and layer-specific encapsulation terminology.
- **Evidence:**
  - Among `192.168.250.125`, `10.20.141.132`, `49.69.147.197`, and `172.23.182.251`, the public (non-private) IPv4 address is `49.69.147.197`.
  - Among `192.168.250.15`, `192.168.254.17`, `192.168.305.19`, and `192.168.199.13`, `192.168.305.19` is invalid because octet `305` exceeds the 8-bit maximum of `255`.
  - `TCP` requires a three-way handshake (`SYN`, `SYN-ACK`, `ACK`) for reliable delivery, and both TCP/UDP support approximately `65` thousand ports (`65,535` total).
  - Encapsulation wraps IP packets inside a `Frame` over Wi-Fi, application data inside a `Datagram` over UDP, and application data inside a `Segment` over TCP.
- **Result:** Verified IPv4 address validation rules, transport protocol behavior, and PDU naming across layers.

### 3. Raw HTTP Interrogation via Telnet
- **Method:** Connected directly to the target web server on TCP port `80` using `telnet <TARGET_IP> 80` and issued a manual HTTP `GET` request to inspect the response headers and body.
- **Evidence:**
  - The HTTP response headers identified the web server software and version as `lighttpd/1.4.63`.
  - Viewing the returned HTTP page body revealed the challenge flag (`[REDACTED]`).
- **Result:** Enumerated the exact web server version (`lighttpd/1.4.63`) and retrieved the page flag over a raw TCP socket.

## Findings

| # | Item | Location / Source | Result |
| :--- | :--- | :--- | :--- |
| 1 | End-to-end application communication layer | OSI Model (Task 2) | Layer `4` (Transport) |
| 2 | Packet routing layer | OSI Model (Task 2) | Layer `3` (Network) |
| 3 | Application data encoding layer | OSI Model (Task 2) | Layer `6` (Presentation) |
| 4 | Same-segment host transfer layer | OSI Model (Task 2) | Layer `2` (Data Link) |
| 5 | HTTP layer in TCP/IP model | TCP/IP Model (Task 3) | `Application Layer` (covers `3` OSI layers) |
| 6 | Non-private (public) IPv4 address | IP Addresses & Subnets (Task 4) | `49.69.147.197` |
| 7 | Invalid IPv4 address | IP Addresses & Subnets (Task 4) | `192.168.305.19` (octet > 255) |
| 8 | Handshake protocol & port space | UDP and TCP (Task 5) | `TCP` (`~65` thousand ports) |
| 9 | Encapsulation units (Wi-Fi / UDP / TCP) | Encapsulation (Task 6) | `Frame` / `Datagram` / `Segment` |
| 10 | Target HTTP server name and version | `telnet <TARGET_IP> 80` | `lighttpd/1.4.63` |
| 11 | Target web page flag | `telnet <TARGET_IP> 80` (`GET / HTTP/1.1`) | `[REDACTED]` |

## Analysis
Understanding how protocols map across the OSI and TCP/IP stacks explains why plain-text utilities like `telnet` can interact directly with application-layer services. Because HTTP rides atop a standard TCP stream (Layer 4) without encryption, opening a raw TCP socket to port `80` and typing valid HTTP syntax bypasses browser rendering and exposes raw `Server:` response headers (`lighttpd/1.4.63`) alongside the underlying page payload.

## Key Takeaways
- **Memorize layer boundaries and PDUs:** Knowing which layer handles frames (`Layer 2`), packets (`Layer 3`), segments (`TCP`), and datagrams (`UDP`) is essential for reading packet captures and troubleshooting connectivity.
- **Recognize RFC 1918 private ranges:** `10.0.0.0/8`, `172.16.0.0/12`, and `192.168.0.0/16` are reserved for internal networks; addresses outside these blocks (such as `49.69.147.197`) are publicly routable, and any octet above `255` is invalid.
- **Use `telnet` or `nc` for raw service banner grabbing:** Plain-text TCP protocols (HTTP, SMTP, POP3, FTP) can be queried directly from the terminal to verify service versions and responses without specialized clients.

## References
- TryHackMe Room: *Networking Concepts* (`https://tryhackme.com/room/networkingconcepts`)
