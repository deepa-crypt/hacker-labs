# Networking Core Protocols - DNS, WHOIS, HTTP, FTP, SMTP, POP3 & IMAP Report

| Field | Detail |
| :--- | :--- |
| **Platform** | TryHackMe |
| **Room / Challenge** | Networking Core Protocols |
| **Category** | Network Fundamentals / Application Layer Protocols |
| **Difficulty** | Easy |
| **Tools** | `nslookup`, `whois`, `telnet`, `ftp`, Wireshark |
| **Artifacts** | Target HTTP, FTP, SMTP, POP3 (`Dovecot`), and IMAP services (`<TARGET_IP>`) |
| **Status** | Completed |

## Objective
Investigate core OSI Layer 7 application protocols—DNS, WHOIS, HTTP(S), FTP, SMTP, POP3, and IMAP—using command-line clients (`nslookup`, `whois`, `telnet`, `ftp`) and Wireshark packet inspection to query domain records, retrieve files, and interact directly with mail and web services.

## Lab Environment
- **Platform:** TryHackMe target machine (`<TARGET_IP>`) running HTTP, FTP, SMTP, POP3, and IMAP services
- **Files provided:** Remote `flag.html`, `flag.txt` (via anonymous FTP), and POP3 mailbox messages
- **Constraints:** Live target IPs replaced with `<TARGET_IP>`; raw flag strings are redacted per TryHackMe publishing guidelines

## Background
Application-layer protocols govern how user-facing services resolve names, transfer files, serve web content, and route electronic mail over TCP/UDP sockets. **DNS** (UDP/TCP port `53`) translates domain names into IP addresses via resource records (`A`, `AAAA`, `CNAME`, `MX`), while **WHOIS** queries public domain registration databases. Because plain-text protocols such as **HTTP** (`TCP 80`), **FTP** (`TCP 21`), **SMTP** (`TCP 25`), **POP3** (`TCP 110`), and **IMAP** (`TCP 143`) rely on human-readable ASCII commands and responses, analysts can interact with them directly via `telnet` or inspect their streams in cleartext with Wireshark.

## Investigation

### 1. Domain Name System (`DNS`) and `WHOIS` Lookups
- **Method:** Queried DNS resource records using `nslookup www.example.com` and inspected public domain registration records via `whois x.com` and `whois twitter.com`.
- **Evidence:**
  - `AAAA` records map domain names to IPv6 addresses, while `MX` records specify mail exchange servers.
  - `whois x.com` reported a domain creation date of `1993-04-02`.
  - `whois twitter.com` reported a domain creation date of `2000-01-21`.
- **Result:** Verified DNS record resolution behavior and extracted domain registration timestamps via WHOIS.

### 2. Web Access (`HTTP`/`HTTPS`) and File Transfer (`FTP`)
- **Method:** Captured HTTP traffic in Wireshark (`http` filter and `Follow -> HTTP Stream`), issued a manual `GET /flag.html HTTP/1.1` request via `telnet <TARGET_IP> 80`, and connected to the FTP service via `ftp <TARGET_IP>` (`TCP 21`) using `anonymous` authentication.
- **Evidence:**
  - Sending `GET /flag.html HTTP/1.1` with a `Host:` header over `telnet` returned the HTTP response containing `flag.html` (`[REDACTED]`).
  - Authenticating to FTP as `anonymous`, listing directory contents (`ls`), and downloading `flag.txt` (`get flag.txt` / `RETR flag.txt`) retrieved the flag file (`[REDACTED]`).
- **Result:** Demonstrated raw HTTP request construction over TCP port `80` and cleartext file retrieval over anonymous FTP.

### 3. Email Protocols (`SMTP`, `POP3`, and `IMAP`)
- **Method:** Connected to the target mail services using `telnet` on `TCP 25` (SMTP) and `TCP 110` (POP3), issuing protocol commands manually, and reviewed IMAP (`TCP 143`) mailbox retrieval syntax.
- **Evidence:**
  - In SMTP (`TCP 25`), `HELO`/`EHLO`, `MAIL FROM`, and `RCPT TO` set up the envelope, `DATA` initiates the email message content, and a single period (`.`) on its own line terminates the message body.
  - Connecting to POP3 (`TCP 110`) returned the server banner `+OK [XCLIENT] Dovecot (Ubuntu) ready.`, identifying the POP3 daemon as `Dovecot`.
  - Authenticating to POP3 as `strategos` (`USER strategos`, `PASS`, `LIST`, `RETR 4`) retrieved the fourth email message containing the flag (`[REDACTED]`).
  - In IMAP (`TCP 143`), the command `FETCH 4 body[]` retrieves the full contents of the fourth email message.
- **Result:** Identified the POP3 server software (`Dovecot`), retrieved stored email messages via raw `telnet` commands, and confirmed SMTP/IMAP protocol syntax.

## Findings

| # | Item | Location / Source | Result |
| :--- | :--- | :--- | :--- |
| 1 | DNS record type for IPv6 addresses | Task 2 (`DNS`) | `AAAA` |
| 2 | DNS record type for mail servers | Task 2 (`DNS`) | `MX` |
| 3 | `x.com` domain creation date | `whois x.com` | `1993-04-02` |
| 4 | `twitter.com` domain creation date | `whois twitter.com` | `2000-01-21` |
| 5 | HTTP `flag.html` content | `telnet <TARGET_IP> 80` (`GET /flag.html HTTP/1.1`) | `[REDACTED]` |
| 6 | Anonymous FTP `flag.txt` content | `ftp <TARGET_IP>` (`anonymous` -> `get flag.txt`) | `[REDACTED]` |
| 7 | SMTP command starting message body | Task 6 (`SMTP`) | `DATA` |
| 8 | SMTP indicator ending email input | Task 6 (`SMTP`) | `.` (single period on a line) |
| 9 | Remote POP3 server software | `telnet <TARGET_IP> 110` banner | `Dovecot` |
| 10 | POP3 fourth email flag | `telnet <TARGET_IP> 110` (`USER strategos`, `RETR 4`) | `[REDACTED]` |
| 11 | IMAP command to retrieve 4th message | Task 8 (`IMAP`) | `FETCH 4 body[]` |

## Analysis
Because core application protocols such as HTTP, FTP, SMTP, POP3, and IMAP transmit structured ASCII commands over standard TCP ports (`80`, `21`, `25`, `110`, `143`), any raw TCP client like `telnet` can act as a manual protocol client. Furthermore, without transport-layer encryption (`HTTPS`, `FTPS`/`SFTP`, `SMTPS`, `POP3S`, `IMAPS`), Wireshark's `Follow -> TCP/HTTP Stream` reconstructs usernames, passwords, commands (`USER`, `PASS`, `RETR`), and transferred files in full cleartext.

## Key Takeaways
- **Know default ports and protocol roles:** DNS (`53`), HTTP (`80`), HTTPS (`443`), FTP (`21`), SMTP (`25` — sending), POP3 (`110` — downloading), and IMAP (`143` — multi-device syncing).
- **Use `telnet` for manual protocol testing:** Issuing raw `GET` requests (followed by a `Host:` header and double Enter) or manual `USER`/`PASS`/`LIST`/`RETR` commands verifies service behavior and banners (`Dovecot`) directly.
- **Cleartext protocols expose credentials and payloads:** Unencrypted FTP, HTTP, and POP3 traffic can be fully reconstructed in Wireshark; always prefer TLS-encrypted equivalents in production environments.

## References
- TryHackMe Room: *Networking Core Protocols*
- RFC 1035 (*DNS*), RFC 3912 (*WHOIS*), RFC 9110 (*HTTP*), RFC 959 (*FTP*), RFC 5321 (*SMTP*), RFC 1939 (*POP3*), & RFC 9051 (*IMAP*)
