# Santa's Little IDOR - Multi-Vector IDOR & Predictable UUIDv1 Exploitation Report

| Field | Detail |
| :--- | :--- |
| **Platform** | TryHackMe |
| **Room / Challenge** | Santa's Little IDOR |
| **Category** | Web Security / Access Control (IDOR) |
| **Difficulty** | Easy |
| **Tools** | Browser Developer Tools (Network & Local Storage), Burp Suite (Proxy & Intruder), `base64` |
| **Artifacts** | `TryPresentMe` web application (`view_accountinfo`, `/children/view`, `/children/edit`, `/parents/vouchers/claim`) |
| **Date completed** | 2026-12-15 |
| **Status** | Completed |

## Objective
Identify and exploit four distinct Insecure Direct Object Reference (IDOR) vectors on the `TryPresentMe` platform—plain `user_id` manipulation via `localStorage`, Base64-encoded child IDs, MD5-hashed child IDs, and time-based UUIDv1 voucher codes—to perform horizontal privilege escalation and recover unauthorized parent, child, and voucher records.

## Lab Environment
- **Platform:** TryHackMe target web server (`http://<TARGET_IP>`) proxied through Burp Suite (`127.0.0.1:8080`)
- **Files provided:** Live `TryPresentMe` parent/child dashboard and voucher redemption endpoints
- **Constraints:** Black-box web interaction; live target IP replaced with placeholder

## Background
Insecure Direct Object Reference (IDOR) occurs when an application enforces authentication (verifying user identity via session cookies or tokens) but fails to perform server-side authorization checks before returning objects referenced by user-supplied parameters. While most IDOR vulnerabilities result in horizontal privilege escalation (accessing another user's records at the same privilege level), developers frequently attempt to mask sequential identifiers using `localStorage` entries, Base64 encoding, unsalted MD5 hashes, or Version 1 UUIDs (`UUIDv1`). Because `UUIDv1` embeds a predictable 100-nanosecond timestamp alongside a clock sequence and node/MAC identifier, vouchers generated within a known time window can be enumerated and brute-forced.

## Investigation

### Enumeration

1. **Authentication vs. Authorization & Plain `user_id` Inspection**
- **Method:** Authenticated to the `TryPresentMe` dashboard, opened Browser Developer Tools (`Inspect -> Network`), refreshed the page to inspect background API calls, and examined `Storage -> Local Storage`.
- **Evidence:**
  - The background request `view_accountinfo` queried details using `user_id=10` stored inside the `auth_user` entry in `localStorage`.
  - Modifying `user_id` inside `localStorage` (`auth_user`) to `11` and refreshing loaded another parent's dashboard.
  - Iterating `user_id` values in the `view_accounts` / `view_accountinfo` parameter identified `user_id` `15` as the parent account with `10` children.
- **Result:** Confirmed horizontal privilege escalation via unvalidated client-side `localStorage` object references.

2. **Encoded & Hashed Child Endpoint Enumeration (`/children/view` & `/children/edit`)**
- **Method:** Monitored the Network tab while clicking the child view and edit icons, decoded Base64 parameters via `echo -n "MTY=" | base64 -d`, and configured Burp Intruder (`Sniper` / Simple list of Base64-encoded IDs `1` through `30`, `MQ==` to `MzA=`) against `GET /children/view?id=§MTY=§`.
- **Evidence:**
  - Viewing a child profile triggered `GET /children/view?id=MTY=` (`MTY=` decodes to `16`).
  - Editing a child profile triggered `GET /children/edit?child=1f0e3dad99908345f7439f8ffabdffc4` (an unsalted MD5 hash of `16`).
  - Fuzzing Base64 IDs `1` through `30` in Burp Intruder identified `id_number` `19` as the child (`Willow`) born on `2019-04-17`.
- **Result:** Bypassed Base64 and MD5 obfuscation to enumerate child records across accounts.

### Exploitation

3. **Predictable UUIDv1 Voucher Brute-Force (`/parents/vouchers/claim`)**
- **Method:** Intercepted a voucher claim request (`POST /parents/vouchers/claim` with parameter `voucher=<UUID>`) in Burp Proxy, calculated the 240 possible minute-aligned `UUIDv1` timestamps between `20:00` and `24:00` UTC on `20 November 2025`, and tested them against the claim endpoint.
- **Evidence:**
  - Captured request structure: `POST /parents/vouchers/claim` with body `voucher=<UUID>`.
  - Over the 4-hour window (`20:00`–`24:00` UTC, 60 minutes/hour = `240` candidate timestamps), testing the minute-level `UUIDv1` values isolated the valid voucher code: `22643e00-c655-11f0-ac99-026ccdf7d769`.
- **Result:** Exploited predictable `UUIDv1` timestamp generation to recover the valid voucher code.

## Findings

| # | Item | Location / Source | Result |
| :--- | :--- | :--- | :--- |
| 1 | Primary privilege escalation class for IDOR | Room concepts (`Identity Defines Our Reach`) | `Horizontal` privilege escalation |
| 2 | Parent `user_id` with `10` children | `localStorage` (`auth_user`) / `view_accounts` parameter | `15` |
| 3 | Child `id_number` born on `2019-04-17` (`Willow`) | `GET /children/view?id=<Base64>` (Burp Intruder `1`–`30`) | `19` |
| 4 | Valid voucher code (`20 Nov 2025`, `20:00–24:00 UTC`) | `POST /parents/vouchers/claim` (`UUIDv1` timestamp brute-force) | `22643e00-c655-11f0-ac99-026ccdf7d769` |

## Analysis
Every endpoint on `TryPresentMe` relied on the client to supply its own object identifier (`user_id` in `localStorage`, Base64/MD5 child IDs in query strings, and `UUIDv1` voucher tokens in POST bodies) without verifying ownership on the backend. Applying Base64 encoding or unsalted MD5 hashing merely disguised sequential integers (`16`, `19`) without adding access control. Similarly, using `UUIDv1` for voucher generation leaked creation timestamps and node identifiers, reducing a seemingly random 128-bit token space to just `240` predictable minute-by-minute candidates.

## Detection and Mitigation
- **Detection:**
  - Monitor web server and API logs for rapid sequential or dictionary-driven requests targeting `/children/view`, `/children/edit`, `view_accountinfo`, and `POST /parents/vouchers/claim` (characteristic of Burp Intruder enumeration).
  - Alert on single authenticated sessions querying multiple distinct `user_id` or `child` identifiers within short timeframes.
- **Mitigation:**
  - **Transition from IDOR to SDOR (Secure Direct Object Reference):** Derive the active `user_id` exclusively from server-side validated session state rather than trusting client-side `localStorage` or request parameters, and verify parent-child ownership in SQL queries (`WHERE child_id = ? AND parent_id = ?`).
  - **Use Cryptographically Random Tokens (`UUIDv4`):** Replace `UUIDv1` voucher codes with `UUIDv4` (random) or high-entropy cryptographically secure pseudo-random tokens (`CSPRNG`) so identifiers cannot be predicted from timestamps.

## Key Takeaways
- **Authentication does not equal authorization:** Validating a user's login session only proves who they are; every endpoint must still verify whether that user owns the requested object.
- **Inspect `localStorage` and background XHR/Fetch calls:** Modern web dashboards often store user identifiers in `localStorage` and pass them into background API calls visible in the browser Network tab.
- **Avoid `UUIDv1` for secrets or vouchers:** `UUIDv1` embeds deterministic timestamps and MAC/node values; always use `UUIDv4` for unpredictable object references and redemption codes.

## References
- TryHackMe Room: *Santa's Little IDOR* (Advent of Cyber)
- OWASP Top 10: *A01:2021 – Broken Access Control*
