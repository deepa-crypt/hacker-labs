# IDOR - Insecure Direct Object Reference Enumeration & API Exploitation Report

| Field | Detail |
| :--- | :--- |
| **Platform** | TryHackMe |
| **Room / Challenge** | IDOR |
| **Category** | Web Security / Access Control (IDOR) |
| **Difficulty** | Easy |
| **Tools** | Web Browser, Developer Tools / URL Address Bar |
| **Artifacts** | Interactive IDOR example site, Customer REST API (`/api/v1/customer?id=`) |
| **Date completed** | 2026-12-15 |
| **Status** | Completed |

## Objective
Understand how Insecure Direct Object Reference (IDOR) vulnerabilities arise in plain, encoded, and hashed identifiers, and exploit predictable numeric IDs in both a sample web interface and a customer API endpoint to retrieve unauthorized user records and flags.

## Lab Environment
- **Platform:** TryHackMe interactive static site and target web application (`https://<TARGET_HOST>.p.thmlabs.com`)
- **Files provided:** Sample profile viewer (`?user_id=`) and live API endpoint (`/api/v1/customer?id=`)
- **Constraints:** Black-box web interaction; raw flag strings are redacted per TryHackMe publishing guidelines

## Background
Insecure Direct Object Reference (IDOR) is an access control vulnerability that occurs when a web server uses user-supplied input (such as query strings, POST parameters, or cookies) to retrieve internal objects or records directly without verifying on the server side that the authenticated session owns or is permitted to access them. Even when applications obfuscate identifiers using encoding (such as Base64) or unsalted cryptographic hashing (such as MD5), predictable input values remain vulnerable to decoding, re-encoding, or sequential enumeration.

## Investigation

### Enumeration

1. **IDOR Fundamentals, Encoding, and Hashing Methodology**
- **Method:** Reviewed the theoretical detection workflows for plain numeric IDs, encoded IDs, hashed IDs, and multi-account differential testing.
- **Evidence:**
  - Identified Base64 (`a-z`, `A-Z`, `0-9`, and `=` padding) as the most common web encoding format used to pass serialized data between pages.
  - Identified MD5 as a common hashing algorithm mistakenly used to mask object IDs.
  - Established that at least `2` separate accounts are required to compare object references and verify horizontal IDOR access control flaws between users.
- **Result:** Defined the core methodology for spotting and testing direct object references across plain, encoded, and hashed parameters.

### Exploitation

2. **Interactive Profile IDOR Exploitation**
- **Method:** Opened the room's interactive "View Site" example application, observed the default profile URL parameter (`user_id=1234`), and modified the query string value to `1000`.
- **Evidence:**
  - Changing the parameter from `1234` to `1000` loaded another user's profile without authorization checks and revealed the example flag (`[REDACTED]`).
- **Result:** Confirmed horizontal/vertical access control bypass via numeric query parameter manipulation.

3. **Customer API Endpoint Enumeration (`/api/v1/customer`)**
- **Method:** Queried the target API endpoint directly in the browser by iterating sequential integer values on the `id` query parameter (`https://<TARGET_HOST>.p.thmlabs.com/api/v1/customer?id=<ID>`).
- **Evidence:**
  - Requesting `/api/v1/customer?id=1` returned the customer record for username `adam84`.
  - Requesting `/api/v1/customer?id=3` returned the customer record disclosing the email address `j@fakemail.thm`.
- **Result:** Extracted sensitive user records across sequential API object IDs due to missing server-side authorization enforcement.

## Findings

| # | Item | Location / Source | Result |
| :--- | :--- | :--- | :--- |
| 1 | Common web ID encoding format | Task 3 (`Encoded IDs`) | `base64` |
| 2 | Common ID hashing algorithm | Task 4 (`Hashed IDs`) | `md5` |
| 3 | Minimum accounts for IDOR testing | Task 5 (`Finding IDORs`) | `2` |
| 4 | Example site profile IDOR flag | Interactive site (`?user_id=1000`) | `[REDACTED]` |
| 5 | Username for customer ID `1` | `https://<TARGET_HOST>.p.thmlabs.com/api/v1/customer?id=1` | `adam84` |
| 6 | Email address for customer ID `3` | `https://<TARGET_HOST>.p.thmlabs.com/api/v1/customer?id=3` | `j@fakemail.thm` |

## Analysis
Both the interactive profile endpoint (`?user_id=`) and the REST API endpoint (`/api/v1/customer?id=`) trusted client-controlled numeric identifiers to fetch backend records without checking session ownership. Because integer identifiers increment predictably (`1`, `2`, `3`, `1000`), substituting different IDs directly exposed other users' usernames, email addresses, and flags. Encoding (Base64) or unsalted hashing (MD5) does not remediate this flaw because attackers can decode Base64 strings or compute hashes of sequential numbers.

## Detection and Mitigation
- **Detection:**
  - Monitor web and API access logs for single sessions or IP addresses enumerating sequential `id` or `user_id` parameters (`/api/v1/customer?id=1`, `2`, `3`...).
  - Alert on anomalous spikes in `200 OK` responses for cross-account object lookups or `403`/`404` probing patterns.
- **Mitigation:**
  - **Enforce Server-Side Object-Level Authorization:** Verify on every request that the authenticated session is explicitly authorized to read or modify the requested record before returning data.
  - **Use Non-Sequential Random Identifiers:** Replace predictable auto-incrementing integers (`1, 2, 3`) with high-entropy, cryptographically random identifiers such as `UUIDv4`.

## Key Takeaways
- **Test with at least two accounts:** Create two separate user accounts during web assessments to capture object IDs from Account A and replay them using Account B's session token.
- **Encoding and hashing are not security controls:** Always inspect query strings, POST bodies, and cookies for Base64 strings (`=`) or 32-character MD5 hashes that wrap predictable underlying IDs.
- **Check REST APIs alongside web pages:** API routes such as `/api/v1/customer?id=` frequently expose raw JSON objects with less front-end validation than standard HTML views.

## References
- TryHackMe Room: *IDOR*
- OWASP API Security Top 10: *API1:2023 – Broken Object Level Authorization (BOLA)*
