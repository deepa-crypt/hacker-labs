# Wireshark: The Basics - Packet Dissection, Navigation & Basic Filtering Report

| Field | Detail |
| :--- | :--- |
| **Platform** | TryHackMe |
| **Room / Challenge** | Wireshark: The Basics |
| **Category** | Network Security and Traffic Analysis |
| **Difficulty** | Easy |
| **Tools** | Wireshark, `md5sum` |
| **Artifacts** | `http1.pcapng`, `Exercise.pcapng` |
| **Date completed** | 2026-12-02 |
| **Status** | Completed |

## Objective
Learn the fundamentals of packet analysis in Wireshark—including interface navigation, capture file properties, OSI-layer packet dissection, object extraction, Expert Info diagnostics, and basic GUI-driven display filtering—using provided PCAP files.

## Lab Environment
- **Platform:** TryHackMe provided virtual machine with Split View running Wireshark
- **Files provided:** `http1.pcapng` (used to simulate walkthrough actions) and `Exercise.pcapng` (used to complete the investigation tasks)
- **Constraints:** Guided analytical exercises on pre-captured traffic; platform rules prohibit publishing raw flag strings

## Background
Wireshark is an open-source, cross-platform network packet analyzer that inspects live traffic and static capture files (PCAP/PCAPNG) without acting as an Intrusion Detection System (IDS) or modifying packet contents. It breaks packets down across OSI layers (Frame/Physical, Data Link MAC, Network IP, Transport TCP/UDP, and Application protocols/data) in three synchronized panes: Packet List, Packet Details, and Packet Bytes. Analysts combine built-in metadata inspection, string/regex packet search, HTTP object extraction, stream reconstruction, and right-click display filters to isolate anomalies efficiently.

## Investigation

### 1. Tool Overview and Capture File Properties
- **Method:** Loaded `Exercise.pcapng` via `File -> Open` and inspected file metadata under `Statistics -> Capture File Properties` and the bottom-right status bar.
- **Evidence:**
  - Capture file comments contained the Task 2 verification flag (`[REDACTED]`).
  - Status bar reported a total packet count of `58620`.
  - Capture File Properties listed the file's SHA256 hash as `f446de335565fb0b0ee5e5a3266703c778b2f3dfad7efeaeccb2da5641a6d6eb`.
- **Result:** Confirmed capture integrity, total packet volume, and embedded capture comments.

### 2. OSI-Layer Packet Dissection
- **Method:** Navigated directly to packet `38` using `Go -> Go to Packet...` and expanded each protocol layer in the Packet Details pane.
- **Evidence:**
  - Frame details showed an arrival date of `05/13/2004`.
  - IPv4 header fields listed a Time-To-Live (TTL) value of `47`.
  - TCP header details recorded a TCP payload size of `424` bytes.
  - HTTP headers revealed an `ETag` value of `9a01a-4696–7e354b00`, with `eXtensible Markup Language` (XML) dissected beneath the HTTP protocol layer.
- **Result:** Extracted granular Layer 1 through Layer 5/7 header attributes and payload formatting from an individual HTTP packet.

### 3. Packet Navigation, Comments, Object Extraction, and Expert Info
- **Method:** Used `Edit -> Find Packet` (`Ctrl+F`) to search packet details, inspected packet comments (`Ctrl+G`), exported raw packet bytes (`md5sum`) and HTTP objects (`File -> Export Objects -> HTTP`), and reviewed `Analyze -> Expert Information`.
- **Evidence:**
  - Searching for the string `r4w` in packet details located HTML content identifying artist 1 as `r4w8173`.
  - Reading the packet comment on packet `12` directed the investigation to packet `39765`, where exporting the raw packet bytes and running `md5sum` yielded the Task 4.2 flag hash (`[REDACTED]`).
  - Exporting HTTP objects (`File -> Export Objects -> HTTP`) and sorting by filename revealed a `.txt` file containing the alien name `PACKETMASTER`.
  - Opening `Analyze -> Expert Information` reported `1636` warnings across the capture.
- **Result:** Recovered embedded analyst notes, extracted transferred application files, and quantified protocol-level warnings.

### 4. GUI Display Filtering and Stream Reconstruction
- **Method:** Applied right-click GUI filters (`Apply as Filter -> Selected`) and reconstructed application-layer conversations (`Analyze -> Follow -> HTTP Stream`).
- **Evidence:**
  - Navigating to packet `4`, right-clicking `Hypertext Transfer Protocol`, and applying it as a filter generated the display filter query `http`, narrowing the status bar count to `1089` displayed packets.
  - Navigating to packet `33790` and following the HTTP stream revealed a total of `3` artists in the stream payload, with the second artist (`artist=2`) named `Blad3`.
- **Result:** Demonstrated noise reduction via GUI-generated display filters and reassembled raw client-server HTTP traffic to inspect application payloads.

## Findings

| # | Item | Location / Source | Result |
| :--- | :--- | :--- | :--- |
| 1 | Walkthrough simulation file | Task 1 / VM directory | `http1.pcapng` |
| 2 | Investigation exercise file | Task 1 / VM directory | `Exercise.pcapng` |
| 3 | Capture file comments flag | `Statistics -> Capture File Properties` | `[REDACTED]` |
| 4 | Total packet count | Status bar / `Capture File Properties` | `58620` |
| 5 | Capture file SHA256 hash | `Statistics -> Capture File Properties` | `f446de335565fb0b0ee5e5a3266703c778b2f3dfad7efeaeccb2da5641a6d6eb` |
| 6 | Markup language under HTTP (Packet 38) | Packet `38` -> Packet Details pane | `eXtensible Markup Language` |
| 7 | Packet 38 arrival date | Packet `38` -> Frame details | `05/13/2004` |
| 8 | Packet 38 TTL value | Packet `38` -> IPv4 header | `47` |
| 9 | Packet 38 TCP payload size | Packet `38` -> TCP header | `424` |
| 10 | Packet 38 ETag value | Packet `38` -> HTTP header | `9a01a-4696–7e354b00` |
| 11 | Artist 1 name (`r4w` search) | `Ctrl+F` (String in Packet Details) | `r4w8173` |
| 12 | Packet 12 comment -> Packet 39765 MD5 hash | Packet `12` comment / `md5sum` on exported packet `39765` | `[REDACTED]` |
| 13 | Alien name in exported `.txt` file | `File -> Export Objects -> HTTP` | `PACKETMASTER` |
| 14 | Total Expert Info warnings | `Analyze -> Expert Information` | `1636` |
| 15 | Filter query from Packet 4 HTTP layer | Packet `4` -> `Apply as Filter` | `http` |
| 16 | Displayed packets for `http` filter | Status bar (`http` filter active) | `1089` |
| 17 | Total artists in Packet 33790 HTTP stream | Packet `33790` -> `Follow -> HTTP Stream` | `3` |
| 18 | Second artist name (`artist=2`) | Packet `33790` -> `Follow -> HTTP Stream` | `Blad3` |

## Analysis
Wireshark's three-pane architecture links high-level packet summaries directly to OSI protocol headers and raw hex/ASCII bytes, allowing analysts to inspect fields without memorizing filter syntax upfront. Using `Statistics -> Capture File Properties` establishes file provenance via SHA256 hashes and surfaces analyst comments before deep inspection begins. When investigating application-layer activity, combining `Find Packet` string searches with `File -> Export Objects` and `Follow HTTP Stream` reconstructs transferred files and cleartext parameters (such as artist records) that would otherwise remain fragmented across individual TCP segments. Finally, `Expert Information` aggregates protocol anomalies by severity, though findings must be validated manually to rule out false positives.

## Key Takeaways
- **Verify capture metadata first:** Check `Statistics -> Capture File Properties` for SHA256 hashes, capture timestamps, and embedded comments before starting packet-level analysis.
- **Match search scope to the right pane:** When using `Edit -> Find Packet` (`Ctrl+F`), select the exact pane (`Packet List`, `Packet Details`, or `Packet Bytes`) where the target string or hex value resides.
- **Use GUI actions to build filters and streams:** Right-clicking protocol fields (`Apply as Filter`) and following streams (`Analyze -> Follow -> HTTP Stream`) accelerates triage and reconstructs fragmented payloads cleanly.
- **Note session persistence differences:** Packet comments can be saved inside capture files, whereas packet marks (`Ctrl+M`) and temporary conversation colorizations reset when the capture is closed.

## References
- TryHackMe Room: *Wireshark: The Basics* (`https://tryhackme.com/room/wiresharkthebasics`)
- Wireshark Official Documentation: *Packet Dissection*, *Expert Information*, & *Exporting Objects*
