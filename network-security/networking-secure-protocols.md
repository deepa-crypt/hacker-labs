# Networking Secure Protocols - TLS, HTTPS, SSH, Secure Email, VPN & TLS Decryption Report

| Field | Detail |
| :--- | :--- |
| **Platform** | TryHackMe |
| **Room / Challenge** | Networking Secure Protocols |
| **Category** | Network Fundamentals / Cryptographic & Secure Protocols |
| **Difficulty** | Easy |
| **Tools** | Wireshark |
| **Artifacts** | `randy-chromium.pcapng`, TLS pre-master secret key file |
| **Status** | Completed |

## Objective
Examine how cryptographic protocols secure cleartext network communications—covering TLS/SSL certificates, HTTPS packet flows, SMTPS/POP3S/IMAPS, SSH/SFTP/FTPS, and VPNs—and decrypt captured HTTPS (`HTTP/2`) traffic in Wireshark using a TLS key log file to recover submitted login credentials.

## Lab Environment
- **Platform:** TryHackMe guided networking module and local packet analysis workspace running Wireshark
- **Files provided:** `randy-chromium.pcapng` and an accompanying TLS key log file located in `Documents`
- **Constraints:** Static PCAP analysis; raw flag strings are redacted per TryHackMe publishing guidelines

## Background
Cleartext application protocols (HTTP, SMTP, POP3, IMAP, Telnet, FTP) transmit credentials and payloads in plaintext across the wire. **Transport Layer Security (TLS)**—built as an upgrade to **SSL** (Secure Sockets Layer)—adds encryption, integrity, and server authentication via Certificate Authority (CA)-signed X.509 certificates. Similarly, **SSH** (`OpenSSH`) secures remote terminal access and file transfers (`SFTP`), while **VPNs** establish encrypted tunnels connecting remote users and branch sites to internal corporate networks. When TLS session keys are logged by a browser (`SSLKEYLOGFILE`), analysts can load those keys into Wireshark to decrypt `HTTPS` and `HTTP/2` traffic for forensic inspection.

## Investigation

### 1. TLS, HTTPS Handshake Inspection, and Secure Email Protocols
- **Method:** Reviewed TLS/SSL certificate trust principles, examined the Wireshark HTTPS capture breakdown for handshake negotiation and session establishment, and compared encrypted vs. cleartext email protocols.
- **Evidence:**
  - TLS upgraded and built upon `SSL` (`TLS 1.0` succeeded `SSL 3.0`), and a `self-signed certificate` cannot confirm server authenticity because no trusted third-party Certificate Authority has verified it.
  - In the Wireshark HTTPS packet flow screenshots, TLS negotiation and session establishment spanned `8` packets, with the encrypted `GET /login` request located in packet `10`.
  - Among `SMTPS`, `POP3S`, and `IMAP`, `IMAP` lacks transport-layer encryption by default, allowing login credentials to be extracted from captured traffic.
- **Result:** Confirmed TLS handshake packet counts, certificate trust limitations, and cleartext exposure in unencrypted `IMAP` traffic.

### 2. Remote Access (`SSH`), Secure File Transfer (`SFTP`/`FTPS`), and `VPN` Concepts
- **Method:** Reviewed open-source SSH implementations, mapped cleartext TCP ports to their encrypted protocol counterparts (`Telnet`/`SSH`, `FTP`/`SFTP`/`FTPS`), and evaluated site-to-site and client-to-site VPN architectures.
- **Evidence:**
  - `OpenSSH` (released by OpenBSD developers in 1999) is the standard open-source implementation of the SSH protocol.
  - Matching cleartext TCP ports to their corresponding secure protocol ports unlocked the Task 6 interactive flag (`[REDACTED]`).
  - A `VPN` connects remote users and branch offices securely to resources located inside a company's main branch.
- **Result:** Verified secure protocol replacements for legacy cleartext services and remote site connectivity mechanisms.

### 3. Decrypting `HTTPS` / `HTTP/2` Traffic in Wireshark (`randy-chromium.pcapng`)
- **Method:** Opened `randy-chromium.pcapng` in Wireshark (`File -> Open`), loaded the provided TLS key log file via TLS protocol preferences (right-clicking a TLS packet -> `Protocol Preferences -> Transport Layer Security -> (Pre)-Master-Secret log filename`), filtered decrypted traffic with `http2`, and inspected the `POST /login` packet stream.
- **Evidence:**
  - Filtering for `http2` located a `POST /login/...` request followed immediately by a `DATA` frame carrying application payload from the same source IP to the same destination IP in packet `366`.
  - Expanding the second `HTTP2` header and the `HTML Form URL Encoded` (`Form Items`) tree in packet `366` exposed the submitted user password (`[REDACTED]`).
- **Result:** Successfully decrypted TLS-protected `HTTP/2` traffic and extracted the cleartext form password from packet `366`.

## Findings

| # | Item | Location / Source | Result |
| :--- | :--- | :--- | :--- |
| 1 | Predecessor protocol upgraded by TLS | Task 2 (`TLS`) | `SSL` |
| 2 | Certificate type unable to confirm server authenticity | Task 2 (`TLS`) | `self-signed certificate` |
| 3 | Packets used for TLS negotiation & establishment | Task 3 (`HTTPS` screenshot) | `8` |
| 4 | Packet containing `GET /login` over HTTPS | Task 3 (`HTTPS` screenshot) | `10` |
| 5 | Protocol exposing login credentials in cleartext | Task 4 (`SMTPS`, `POP3S`, `IMAP`) | `IMAP` |
| 6 | Open-source implementation of SSH | Task 5 (`SSH`) | `OpenSSH` |
| 7 | Cleartext-to-secure TCP port mapping flag | Task 6 (`SFTP and FTPS` interactive task) | `[REDACTED]` |
| 8 | Technology connecting remote sites to main branch | Task 7 (`VPN`) | `VPN` |
| 9 | Decrypted `HTTP/2` POST login password | `randy-chromium.pcapng` -> Packet `366` (`HTML Form URL Encoded`) | `[REDACTED]` |

## Analysis
Encryption protects confidentiality in transit, rendering protocols like `SMTPS`, `POP3S`, `SSH`, `SFTP`, `FTPS`, and `HTTPS` unreadable to passive network sniffers—unlike unencrypted `IMAP` or `HTTP`. However, in `HTTP/2` over TLS, a single logical `POST /login` submission is frequently split across consecutive frames: a `HEADERS` frame (`POST /login/...`) followed by a `DATA` frame carrying the URL-encoded body (packet `366` from the same source-to-destination IP pair). Once the browser's TLS key log file is configured in Wireshark, TLS decryption exposes both frames and allows direct inspection of `HTML Form URL Encoded` form items.

## Key Takeaways
- **Trust CA-signed certificates, not self-signed ones:** Self-signed certificates encrypt traffic but offer no third-party identity verification against Man-in-the-Middle impersonation.
- **Pair `HEADERS` and `DATA` frames in `HTTP/2`:** When investigating decrypted `http2` traffic in Wireshark, check the immediately following `DATA` packet from the same `src -> dst` IP pair to view `POST` form payloads.
- **Right-click a TLS packet to configure key logs:** Accessing TLS protocol preferences directly from a TLS packet context menu streamlines loading `(Pre)-Master-Secret` key files during HTTPS investigations.

## References
- TryHackMe Room: *Networking Secure Protocols*
- RFC 8446 (*TLS 1.3*), RFC 4251 (*SSH Protocol Architecture*), & Wireshark Documentation (*TLS Decryption*)
