# Wireshark: Traffic Analysis - Network Anomaly Detection & Protocol Investigation Report

| Field | Detail |
| :--- | :--- |
| **Platform** | TryHackMe |
| **Room / Challenge** | Wireshark: Traffic Analysis |
| **Category** | Network Security and Traffic Analysis |
| **Difficulty** | Easy |
| **Tools** | Wireshark, CyberChef |
| **Artifacts** | `nmap/Exercise.pcapng`, `arp/Exercise.pcapng`, `dhcp-netbios.pcap`, `kerberos.pcap`, `icmp-tunnel.pcap`, `dns.pcap`, `ftp.pcap`, `user-agent.cap`, `http.pcapng`, `https/Exercise.pcap`, `KeysLogFile.txt`, `Bonus-exercise.pcap` |
| **Date completed** | 2026-12-02 |
| **Status** | Completed |

## Objective
Correlate packet-level artifacts in Wireshark across multiple capture files to detect network scanning, ARP poisoning/MitM credential harvesting, host identities (DHCP, NetBIOS, Kerberos), DNS/ICMP tunneling, cleartext FTP/HTTP attacks (including Log4j), HTTPS decryption via TLS key logs, and firewall ACL rule generation.

## Lab Environment
- **Platform:** TryHackMe provided virtual machine with Wireshark and CyberChef
- **Files provided:** Multiple scenario PCAPs located under `Desktop/exercise-pcaps/` (`nmap/`, `arp/`, `dhcp-netbios-kerberos/`, `dns-icmp/`, `ftp/`, `http/`, `https/`, `bonus/`) plus `KeysLogFile.txt`
- **Constraints:** Static PCAP analysis; raw flag strings are redacted per TryHackMe publishing guidelines

## Background
Investigating real-world security incidents requires correlating header flags, timing, payloads, and protocol anomalies across multiple packets rather than relying on single-packet inspection. Attackers frequently abuse legitimate protocols—such as ARP broadcasts for Man-in-the-Middle (MitM) interception, ICMP echo payloads or oversized DNS queries for covert tunneling, malformed HTTP `User-Agent` strings for Log4j (`JNDI`) exploitation, and cleartext FTP/HTTP authentication—while modern TLS traffic can be decrypted when pre-master secret key logs (`KeysLogFile.txt`) are available.

## Investigation

### 1. Nmap Scan Identification
- **Method:** Opened `Desktop/exercise-pcaps/nmap/Exercise.pcapng` and filtered TCP handshake flags (`tcp.flags.syn == 1 and tcp.flags.ack == 0 and tcp.window_size > 1024`), port `80` traffic (`tcp.port == 80`), ICMP Port Unreachable responses (`icmp.type == 3 and icmp.code == 3`), and UDP destination ports (`udp.dstport >= 50 and udp.port <= 70`).
- **Evidence:**
  - TCP Connect filter matched `1000` packets, and inspecting `tcp.port == 80` confirmed `TCP Connect` scan behavior.
  - ICMP type `3` / code `3` filter matched `1083` UDP closed-port messages.
  - Within UDP ports `55–70`, ports `53`, `67`, and `69` returned ICMP Destination Unreachable errors, leaving port `68` open.
- **Result:** Differentiated TCP Connect scan patterns from SYN scans and identified open vs. closed UDP ports using ICMP error correlation.

### 2. ARP Poisoning and Man-in-the-Middle (MitM) Analysis
- **Method:** Opened `Desktop/exercise-pcaps/arp/Exercise.pcapng`, detected duplicate MAC/IP announcements (`arp.duplicate-address-detected or arp.duplicate-address-frame`), filtered attacker ARP requests (`arp.opcode == 1 and arp.src.hw_mac == 00:0c:29:e2:18:b4`), and inspected intercepted HTTP POST payloads (`urlencoded-form matches ".+"`).
- **Evidence:**
  - Duplicate ARP alerts identified the attacker's MAC address as `00:0c:29:e2:18:b4`, which generated `284` ARP requests.
  - Filtering `http and eth.addr == 00:0c:29:e2:18:b4` revealed `90` HTTP packets received by the attacker.
  - Inspecting HTTP POST requests with URL-encoded form data uncovered `6` sniffed username/password pairs, including password `clientnothere!` for `Client986` and comment `Nice work!` from `Client354`.
- **Result:** Confirmed an active ARP spoofing MitM attack and extracted cleartext credentials harvested from intercepted HTTP form submissions.

### 3. Host Identification via DHCP, NetBIOS, and Kerberos
- **Method:** Analyzed `dhcp-netbios.pcap` using `dhcp.option.hostname contains "A30"`, NBNS registration filters for `LIVALJM`, and `dhcp.option.dhcp == 3 && dhcp.option.requested_ip_address == 172.16.13.85`; analyzed `kerberos.pcap` using `kerberos.CNameString contains "u5"` and `kerberos.CNameString contains "$"`.
- **Evidence:**
  - Host `Galaxy A30` mapped to MAC address `9a:81:41:cb:96:6c`.
  - Workstation `LIVALJM` generated `16` NetBIOS registration requests.
  - IP address `172.16.13.85` was requested by host `Galaxy-A12`.
  - Kerberos user `u5` originated from `10[.]1[.]12[.]2`, and the domain machine account ending in `$` identified the host `xp1$`.
- **Result:** Mapped endpoint MACs, hostnames, IP assignments, and Active Directory user/machine accounts across broadcast and authentication traffic.

### 4. Covert Tunneling over ICMP and DNS
- **Method:** Filtered `icmp-tunnel.pcap` for oversized payloads containing protocol strings (`(data.len > 64) and (icmp contains "ssh" or icmp contains "ftp" or icmp contains "tcp" or icmp contains "http")`) and filtered `dns.pcap` for abnormally long query names (`dns.qry.name.len > 40 and !mdns && dns.qry.name contains ".com"`).
- **Evidence:**
  - Oversized ICMP packets contained `SSH` protocol negotiation and encryption strings in the packet bytes pane.
  - Long non-mDNS queries (>40 characters) targeted the root domain `dataexfil[.]com`.
- **Result:** Detected covert SSH-over-ICMP tunneling and DNS data exfiltration channels.

### 5. Cleartext Protocol Analysis (FTP and HTTP / Log4j)
- **Method:** Analyzed `ftp.pcap` via FTP response/command filters (`ftp.response.code == 530`, `ftp.response.code == 213`, `ftp.request.command == "RETR"`, `ftp contains "CHMOD"`), inspected `user-agent.cap` using `http.user_agent` as a custom column, and searched `http.pcapng` for JNDI injection strings (`(http.user_agent contains "$") or (http.user_agent contains "==")`).
- **Evidence:**
  - FTP traffic recorded `737` failed login attempts (`530`), a file size of `39424` bytes (`213`), file `resume.doc` (`RETR`), and permission modification command `CHMOD 777`.
  - In `user-agent.cap`, `6` anomalous `User-Agent` types were identified (including Nmap NSE, Wfuzz, sqlmap, Log4j JNDI, and spoofed browser strings), with a subtle spelling anomaly located in packet `52`.
  - In `http.pcapng`, packet `444` contained a Base64-encoded Log4j payload (`d2dldCBodHRwOi8vNjIuMjEwLjEzMC4yNTAvbGguc2g7Y2htb2QgK3ggbGguc2g7Li9saC5zaA==`), which decoded via CyberChef to a `wget` command contacting `62[.]210[.]130[.]250`.
- **Result:** Reconstructed FTP brute-force and file manipulation activity, isolated scanner/spoofed User-Agents, and decoded a Log4j remote payload delivery stage.

### 6. HTTPS Decryption and Bonus Operational Tasks
- **Method:** Filtered `https/Exercise.pcap` for TLS Client Hello packets (`(http.request or tls.handshake.type == 1) and !(ssdp)`), loaded `KeysLogFile.txt` via `Edit -> Preferences -> Protocols -> TLS`, filtered `http2`, and exported HTTP objects; analyzed `Bonus-exercise.pcap` for cleartext credentials and generated `ipfw` rules via `Tools -> Firewall ACL Rules`.
- **Evidence:**
  - TLS Client Hello to `accounts.google.com` occurred in frame `16`.
  - Decrypting traffic with `KeysLogFile.txt` revealed `115` `HTTP2` packets; frame `322` contained authority header `safebrowsing[.]googleapis[.]com`, and exporting HTTP objects revealed the task flag (`[REDACTED]`).
  - In `Bonus-exercise.pcap`, HTTP Basic Auth credentials appeared in packet `237`, an empty FTP `PASS` submission occurred in packet `170`, packet `99` generated `add deny ip from 10.121.70.151 to any in`, and packet `231` generated `add allow MAC 00:d0:59:aa:af:80 any in`.
- **Result:** Decrypted TLS session traffic using pre-master secrets, located embedded cleartext credentials, and produced actionable firewall ACL rules.

## Findings

| # | Item | Location / Source | Result |
| :--- | :--- | :--- | :--- |
| 1 | Total TCP Connect scan packets | `nmap/Exercise.pcapng` (`tcp.flags.syn == 1 and tcp.flags.ack == 0 and tcp.window_size > 1024`) | `1000` |
| 2 | Scan type on TCP port 80 | `nmap/Exercise.pcapng` (`tcp.port == 80`) | `TCP Connect` |
| 3 | UDP closed port ICMP messages | `nmap/Exercise.pcapng` (`icmp.type == 3 and icmp.code == 3`) | `1083` |
| 4 | Open UDP port in range 55–70 | `nmap/Exercise.pcapng` (`udp.dstport >= 50 and udp.port <= 70`) | `68` |
| 5 | Attacker ARP request count | `arp/Exercise.pcapng` (`arp.opcode == 1 and arp.src.hw_mac == 00:0c:29:e2:18:b4`) | `284` |
| 6 | HTTP packets received by attacker | `arp/Exercise.pcapng` (`http and eth.addr == 00:0c:29:e2:18:b4`) | `90` |
| 7 | Sniffed username & password entries | `arp/Exercise.pcapng` (`urlencoded-form matches ".+"`) | `6` |
| 8 | Password for `Client986` | `arp/Exercise.pcapng` (`urlencoded-form matches "client986"`) | `clientnothere!` |
| 9 | Comment provided by `Client354` | `arp/Exercise.pcapng` (`urlencoded-form matches "client354"`) | `Nice work!` |
| 10 | MAC address of `Galaxy A30` | `dhcp-netbios.pcap` (`dhcp.option.hostname contains "A30"`) | `9a:81:41:cb:96:6c` |
| 11 | NetBIOS registration requests for `LIVALJM` | `dhcp-netbios.pcap` (NBNS filter) | `16` |
| 12 | Host requesting IP `172.16.13.85` | `dhcp-netbios.pcap` (`dhcp.option.requested_ip_address == 172.16.13.85`) | `Galaxy-A12` |
| 13 | Defanged IP of Kerberos user `u5` | `kerberos.pcap` (`kerberos.CNameString contains "u5"`) | `10[.]1[.]12[.]2` |
| 14 | Kerberos domain hostname | `kerberos.pcap` (`kerberos.CNameString contains "$"`) \vert{} `xp1$` |
| 15 | Protocol tunneled inside ICMP | `icmp-tunnel.pcap` (`data.len > 64` + protocol match) | `SSH` |
| 16 | Defanged DNS exfiltration domain | `dns.pcap` (`dns.qry.name.len > 40 and !mdns`) | `dataexfil[.]com` |
| 17 | FTP incorrect login attempts | `ftp.pcap` (`ftp.response.code == 530`) | `737` |
| 18 | Size of file accessed by `ftp` account | `ftp.pcap` (`ftp.response.code == 213`) | `39424` |
| 19 | FTP transferred filename | `ftp.pcap` (`ftp.request.command == "RETR"`) | `resume.doc` |
| 20 | FTP permission modification command | `ftp.pcap` (`ftp contains "CHMOD"`) | `CHMOD 777` |
| 21 | Anomalous `User-Agent` types | `user-agent.cap` (`http.user_agent`) | `6` |
| 22 | Packet with subtle `User-Agent` spelling typo | `user-agent.cap` (`http.user_agent` column review) | `52` |
| 23 | Log4j attack starting packet | `http.pcapng` (`http.user_agent contains "$"` or `"=="`) | `444` |
| 24 | Defanged IP in decoded Log4j payload | `http.pcapng` (Packet `444` Base64 decode) | `62[.]210[.]130[.]250` |
| 25 | Frame of TLS Client Hello to `accounts.google.com` | `https/Exercise.pcap` (`tls.handshake.type == 1`) | `16` |
| 26 | Decrypted HTTP/2 packet count | `https/Exercise.pcap` + `KeysLogFile.txt` (`http2`) | `115` |
| 27 | Defanged authority header in Frame 322 | `https/Exercise.pcap` (Frame `322`) | `safebrowsing[.]googleapis[.]com` |
| 28 | Decrypted HTTPS flag | `https/Exercise.pcap` (`Export Objects -> HTTP`) | `[REDACTED]` |
| 29 | HTTP Basic Auth credentials packet | `Bonus-exercise.pcap` | `237` |
| 30 | Empty FTP password submission packet | `Bonus-exercise.pcap` (`PASS` request) | `170` |
| 31 | `ipfw` rule denying source IP (Packet 99) | `Bonus-exercise.pcap` (`Tools -> Firewall ACL Rules`) | `add deny ip from 10.121.70.151 to any in` |
| 32 | `ipfw` rule allowing destination MAC (Packet 231) | `Bonus-exercise.pcap` (`Tools -> Firewall ACL Rules`) | `add allow MAC 00:d0:59:aa:af:80 any in` |

## Analysis
Network anomalies leave distinct behavioral footprints across protocol layers that become clear when multiple packet fields are correlated. In reconnaissance and MitM captures, TCP window sizes (>1024) distinguish full TCP Connect scans from half-open SYN scans, while duplicate ARP frames expose MAC-to-IP spoofing even when the attacker's real IP does not appear in intercepted Layer 3 headers. Similarly, covert channels violate normal protocol baselines—standard ICMP echo requests carry fixed-size padding rather than >64-byte SSH handshakes, and legitimate DNS queries rarely exceed 40 characters. At the application layer, combining display filters with external decoding (CyberChef) exposes obfuscated Log4j JNDI payloads, while importing TLS key logs restores full HTTP/2 visibility into otherwise encrypted sessions.

## Detection and Mitigation
- **Detection:**
  - Alert on high-rate SYN packets with large window sizes (`tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size > 1024`) and spikes in ICMP Type 3 Code 3 responses to detect port scans.
  - Monitor for duplicate ARP replies (`arp.duplicate-address-detected`) and outbound DNS queries exceeding 40 characters (`dns.qry.name.len > 40`) or oversized ICMP payloads (`icmp && data.len > 64`).
  - Inspect HTTP `User-Agent` headers for `${jndi:` patterns and anomalous tool signatures (`sqlmap`, `Wfuzz`, `Nmap Scripting Engine`).
- **Mitigation:**
  - Enable Dynamic ARP Inspection (DAI) and DHCP Snooping on managed switches to block ARP poisoning and unauthorized IP requests.
  - Replace cleartext protocols (FTP, HTTP Basic Auth) with SFTP and TLS-encrypted HTTPS, and patch vulnerable Apache Log4j instances.
  - Enforce egress filtering and deploy firewall ACL rules (such as generated `ipfw` rules) to block confirmed malicious source IPs and unauthorized hosts.

## Key Takeaways
- **Correlate across protocols:** Use ICMP Destination Unreachable packets (`icmp.type == 3 && icmp.code == 3`) to determine which scanned UDP ports are closed versus open.
- **Filter by Layer 2 MAC during MitM investigations:** When ARP spoofing is active, filtering by the attacker's hardware MAC (`eth.addr`) captures intercepted traffic that IP-based filters miss.
- **Look for baseline deviations in tunneling:** Payload length thresholds (`data.len > 64` for ICMP, `dns.qry.name.len > 40` for DNS) rapidly isolate covert channels inside high-volume captures.
- **Turn findings into containment rules:** Wireshark's `Tools -> Firewall ACL Rules` generator translates packet attributes directly into ready-to-apply firewall syntax (`ipfw`, `iptables`, Cisco IOS, etc.).

## References
- TryHackMe Room: *Wireshark: Traffic Analysis*
- Wireshark Documentation: *TLS Decryption*, *Display Filter Reference*, & *Firewall ACL Rules*
