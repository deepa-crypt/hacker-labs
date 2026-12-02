# Wireshark: Packet Operations - Statistical Analysis & Advanced Filtering Report

| Field | Detail |
| :--- | :--- |
| **Platform** | TryHackMe |
| **Room / Challenge** | Wireshark: Packet Operations |
| **Category** | Network Analysis / Traffic Investigation |
| **Difficulty** | Easy |
| **Tools** | Wireshark |
| **Artifacts** | `Exercise.pcapng` |
| **Date completed** | 2026-12-02 |
| **Status** | Completed |

## Objective
Investigate network traffic within a packet capture using Wireshark’s statistical menus, name resolution, GeoIP mapping, and display filtering operators to extract host details, protocol distributions, and specific packet anomalies.

## Lab Environment
- **Platform:** TryHackMe provided virtual machine running Wireshark
- **Files provided:** `Exercise.pcapng`
- **Constraints:** Guided analytical tasks using existing capture data (no live packet capture required)

## Background
Wireshark provides statistical summaries and a display filter engine capable of dissecting over 3,000 protocols. Combining high-level summaries (such as Protocol Hierarchy, Conversations, and Endpoints) with name resolution and GeoIP databases allows analysts to map traffic flows and identify anomalous hosts quickly. To isolate granular packet attributes without altering the underlying capture file, analysts use comparison operators (`==`, `<`), logical operators (`&&`, `!`), string functions (`contains`, `matches`, `lower`, `upper`, `string`), and set membership (`in`), alongside configuration profiles and filter buttons for workflow efficiency.

## Investigation

### 1. Statistical Overview, Name Resolution, and GeoIP Analysis
- **Method:** Opened `Exercise.pcapng` in Wireshark and queried `Statistics -> Resolved Addresses` (Hosts tab), `Statistics -> Conversations` (IPv4 tab), and `Statistics -> Endpoints` (Ethernet and IPv4 tabs with Name Resolution and MaxMind GeoIP enabled).
- **Evidence:**
  - Resolved hostname starting with `bbc` mapped to `199.232.24.81`.
  - IPv4 Conversations tab listed `435` distinct conversations.
  - Endpoints Ethernet tab with Name Resolution enabled showed `7474` kB transferred from the `Micro-St` MAC prefix.
  - Endpoints IPv4 tab sorted by City showed `4` IP addresses linked to `Kansas City`, and sorting by AS Organisation matched `Blicnet` to `188.246.82.7`.
- **Result:** Established baseline host identities, traffic volumes, and geographic origins across the capture.

### 2. Protocol-Specific Statistics (IPv4, DNS, and HTTP)
- **Method:** Inspected `Statistics -> IPv4 Statistics -> Destinations and Ports`, `Statistics -> DNS`, and `Statistics -> HTTP -> Requests`, sorting columns by packet counts and response values.
- **Evidence:**
  - IPv4 Destinations and Ports showed `10.100.1.33` as the highest-frequency destination address.
  - DNS service statistics recorded a maximum request-response time (`Max Val`) of `0.467897` seconds.
  - HTTP Requests breakdown counted `39` requests directed to `rad[.]msn[.]com`.
- **Result:** Isolated the most active internal target, worst-case DNS latency, and top external HTTP request destination.

### 3. Core Protocol Display Filtering
- **Method:** Applied Layer 3, Layer 4, and Layer 7 display filters in the Wireshark filter toolbar and recorded the displayed packet counts from the status bar.
- **Evidence:**
  - `ip` matched `81420` packets.
  - `ip.ttl < 10` matched `66` packets.
  - `tcp.port == 4444` matched `632` packets.
  - `http.request.method == "GET" && tcp.port == 80` matched `527` packets.
  - `dns.qry.type == 1 && dns.flags.response == 1` matched `51` packets.
- **Result:** Segmented traffic by IP headers, unusually low Time-To-Live (TTL) values, non-standard TCP ports, and specific HTTP/DNS transaction types.

### 4. Advanced Display Filters, Functions, and Profiles
- **Method:** Combined string-matching operators, regular expressions, type conversion functions, configuration profiles (`Edit -> Configuration Profiles`), and saved filter buttons to isolate server headers, port sets, TTL parity, and checksum errors.
- **Evidence:**
  - `http.server contains "Microsoft-IIS" && !(tcp.srcport == 80)` matched `21` packets.
  - `http.server contains "7.5"` matched `71` packets.
  - `tcp.port in {3333 4444 9999}` matched `2235` packets.
  - `string(ip.ttl) matches "[02468]$"` matched `77289` packets.
  - Switching to the `Checksum Control` profile and opening `Analyze -> Expert Info` revealed `34185` `Bad TCP Checksum` packets.
  - Activating the pre-configured toolbar filter button narrowed the view to `261` packets.
- **Result:** Demonstrated precise payload string matching, regex filtering on converted integer fields, and profile-based diagnostic inspection.

## Findings

| # | Item | Location / Source | Result |
| :--- | :--- | :--- | :--- |
| 1 | Hostname starting with `bbc` | `Statistics -> Resolved Addresses` | `199.232.24.81` |
| 2 | Total IPv4 conversations | `Statistics -> Conversations` | `435` |
| 3 | Bytes (k) transferred from `Micro-St` MAC | `Statistics -> Endpoints` (Ethernet) | `7474` |
| 4 | IPs linked to `Kansas City` | `Statistics -> Endpoints` (IPv4 GeoIP) | `4` |
| 5 | IP linked to `Blicnet` AS Organisation | `Statistics -> Endpoints` (IPv4 GeoIP) | `188.246.82.7` |
| 6 | Most used IPv4 destination address | `Statistics -> IPv4 Statistics -> Destinations and Ports` | `10.100.1.33` |
| 7 | Max DNS service request-response time | `Statistics -> DNS` | `0.467897` |
| 8 | HTTP requests to `rad[.]msn[.]com` | `Statistics -> HTTP -> Requests` | `39` |
| 9 | Total IP packets | Display filter: `ip` | `81420` |
| 10 | Packets with TTL less than 10 | Display filter: `ip.ttl < 10` | `66` |
| 11 | Packets using TCP port 4444 | Display filter: `tcp.port == 4444` | `632` |
| 12 | HTTP GET requests on port 80 | Display filter: `http.request.method == "GET" && tcp.port == 80` | `527` |
| 13 | Type A DNS query responses | Display filter: `dns.qry.type == 1 && dns.flags.response == 1` | `51` |
| 14 | Microsoft IIS packets not from source port 80 | Display filter: `http.server contains "Microsoft-IIS" && !(tcp.srcport == 80)` | `21` |
| 15 | Microsoft IIS version 7.5 packets | Display filter: `http.server contains "7.5"` | `71` |
| 16 | Packets on TCP ports 3333, 4444, or 9999 | Display filter: `tcp.port in {3333 4444 9999}` | `2235` |
| 17 | Packets with even TTL values | Display filter: `string(ip.ttl) matches "[02468]$"` | `77289` |
| 18 | Bad TCP Checksum packets | Profile: `Checksum Control` -> `Analyze -> Expert Info` | `34185` |
| 19 | Pre-configured filter button packet count | Toolbar filter button | `261` |

## Analysis
Combining Wireshark's statistical aggregation views with targeted display filters establishes a reliable triage workflow for large packet captures. Statistical menus (`Endpoints`, `Conversations`, and protocol-specific trees) isolate high-volume talkers, external domains, and latency outliers without requiring manual packet-by-packet inspection. Display filters then validate specific hypotheses—such as identifying non-standard port usage (`tcp.port == 4444`), detecting abnormal hop counts (`ip.ttl < 10`), or parsing server banner versions (`http.server contains "7.5"`). Converting numeric fields to strings via `string()` extends regex capabilities to header integers like `ip.ttl`, while configuration profiles enable specialized checks (such as TCP checksum validation) that are disabled by default to preserve performance.

## Key Takeaways
- **Start broad with Statistics:** Use `Protocol Hierarchy`, `Conversations`, and `Endpoints` before writing filters to identify dominant protocols, top talkers, and suspicious external ASNs or geolocations.
- **Prefer negation wrappers (`!(...)`):** Using `!(tcp.srcport == 80)` avoids unexpected matching behavior that `!=` can produce when evaluating packets with multiple fields or missing attributes.
- **Leverage type conversion and set operators:** Functions like `string()`, `lower()`, and `upper()` allow case-insensitive and regex-based filtering on fields that do not natively support pattern matching, while `in {...}` keeps multi-port queries concise.
- **Use Profiles and Filter Buttons:** Isolating heavy diagnostic settings (like TCP checksum validation) into dedicated Configuration Profiles prevents visual clutter and performance overhead during standard investigations.

## References
- TryHackMe Room: *Wireshark: Packet Operations*
- Wireshark Documentation: *Display Filter Reference* & *Statistics Menu*
