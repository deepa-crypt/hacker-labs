# TakeOver - Virtual Host Enumeration & Subdomain Takeover Report

| Field | Detail |
| :--- | :--- |
| **Platform** | TryHackMe |
| **Room / Challenge** | TakeOver |
| **Category** | Web Enumeration / Subdomain Takeover |
| **Difficulty** | Easy |
| **Tools** | `curl`, `ffuf`, `ping`, `tee` |
| **Artifacts** | `futurevera.thm` web application, SecLists subdomain wordlists |
| **Date completed** | 2026-12-07 |
| **Status** | Completed |

## Objective
Enumerate hidden virtual hosts on `futurevera.thm` via HTTP `Host` header fuzzing and inspect virtual host redirect configurations to uncover a dangling external AWS S3 endpoint and retrieve the challenge flag.

## Lab Environment
- **Platform:** TryHackMe target machine (`<TARGET_IP>` mapped locally to `futurevera.thm`)
- **Files provided:** Target web server hosting `futurevera.thm` and local DNS subdomain wordlists
- **Constraints:** `.thm` is not a publicly registered TLD (requires local `/etc/hosts` resolution); raw flag values are redacted per TryHackMe publishing guidelines

## Background
Name-based Virtual Hosting enables a single web server (such as Apache) on a single IP address to serve multiple websites by inspecting the HTTP `Host:` header. When a client sends an unrecognized `Host:` value, the server routes the request to a default fallback virtual host. By measuring that fallback response size as a baseline and fuzzing the `Host:` header with `ffuf`, analysts can filter out default responses and isolate configured virtual hosts. Furthermore, if a subdomain or virtual host points to an external cloud resource (such as an AWS S3 static website bucket) that is later deprovisioned without removing the DNS record or redirect, the dangling endpoint becomes vulnerable to **Subdomain Takeover**.

## Investigation

### Enumeration

1. **Local Name Resolution (`/etc/hosts`)**
- **Method:** Mapped the target IP placeholder to `futurevera.thm` in `/etc/hosts` using `echo "<TARGET_IP> futurevera.thm" | sudo tee -a /etc/hosts` and verified Layer 3 reachability with `ping -c 1 futurevera.thm`.
- **Evidence:**
  - `/etc/hosts` updated via `tee -a` (appending without overwriting `127.0.0.1 localhost`).
  - `ping -c 1 futurevera.thm` resolved `futurevera.thm` directly to `<TARGET_IP>`.
- **Result:** Enabled local hostname resolution for web enumeration tools without querying external DNS servers.

2. **Measuring the HTTP Baseline Response**
- **Method:** Sent an HTTP request to port 80 with a non-existent `Host:` header (`curl -s -o /dev/null -w "%{size_download}\n" -H "Host: randomnonexistent123.futurevera.thm" http://futurevera.thm`) followed by `curl -I` to inspect response headers.
- **Evidence:**
  - `%{size_download}` returned `0` bytes.
  - `curl -I` returned `HTTP/1.1 302 Found` with `Location: https://futurevera.thm/`.
- **Result:** Established `0` bytes as the baseline response size fingerprint for unrecognized virtual hosts on port 80.

3. **Virtual Host Enumeration (`ffuf`)**
- **Method:** Executed `ffuf -w <path_to_wordlist> -u http://futurevera.thm -H "Host: FUZZ.futurevera.thm" -fs 0` to brute-force virtual host names while filtering out `0`-byte fallback responses.
- **Evidence:**
  - Fuzzing uncovered `portal.futurevera.thm`, which returned `Status: 200` and a `69`-byte body:
    ```html
    <h1> portal.futurevera.thm is only availiable via internal VPN </h1>
    ```
  - Subsequent enumeration identified the nested subdomain `secrethelpdesk934752.support.futurevera.thm`, which Apache routed as a distinct configured virtual host rather than falling back to `https://futurevera.thm/`.
- **Result:** Confirmed active `Host`-header virtual host routing and isolated valid internal and support subdomains.

### Exploitation

4. **Inspecting the Target Virtual Host & Subdomain Takeover Endpoint**
- **Method:** Queried `secrethelpdesk934752.support.futurevera.thm` over HTTP while including response headers (`curl -i -H "Host: secrethelpdesk934752.support.futurevera.thm" http://futurevera.thm`).
- **Evidence:**
  - The server responded with an HTTP `302` redirect exposing an external AWS S3 static website endpoint containing the flag:
    ```http
    HTTP/1.1 302 Found
    Location: http://[REDACTED][.s3-website-us-west-3.amazonaws.com/](https://.s3-website-us-west-3.amazonaws.com/)
    Content-Length: 0
    ```
- **Result:** Uncovered the dangling/external AWS S3 redirect target and retrieved the challenge flag (`[REDACTED]`).

## Findings

| # | Item | Location / Source | Result |
| :--- | :--- | :--- | :--- |
| 1 | Default fallback HTTP response | `curl -I -H "Host: randomnonexistent123.futurevera.thm" http://futurevera.thm` | `302 Found` -> `https://futurevera.thm/` (`0` bytes) |
| 2 | Internal portal virtual host | `ffuf` (`Host: portal.futurevera.thm`) | `200 OK` (`69` bytes — internal VPN notice) |
| 3 | Secret support virtual host | `secrethelpdesk934752.support.futurevera.thm` | Active `<VirtualHost *:80>` configuration |
| 4 | Dangling cloud redirect / Flag | `curl -i -H "Host: secrethelpdesk934752.support.futurevera.thm" http://futurevera.thm` | `302 Found` -> `http://[REDACTED].s3-website-us-west-3.amazonaws.com/` |

## Analysis
Apache routed incoming port 80 requests strictly based on the client-supplied `Host:` header. Unrecognized subdomains fell back to a default virtual host issuing a `0`-byte `302` redirect to `https://futurevera.thm/`, allowing `-fs 0` in `ffuf` to eliminate noise cleanly. While `portal.futurevera.thm` served an internal VPN restriction notice (`69` bytes), `secrethelpdesk934752.support.futurevera.thm` was configured with a `302` redirect pointing to an external AWS S3 website endpoint (`*.s3-website-us-west-3.amazonaws.com`). In real-world environments, leaving DNS records or virtual host redirects pointed at deleted or unclaimed cloud buckets allows an attacker to claim the globally unique S3 bucket name and serve arbitrary content under the organization's trusted domain.

## Detection and Mitigation
- **Detection:**
  - Monitor web server access logs for high-volume HTTP requests containing randomized or sequential `Host:` headers originating from a single IP address (indicative of `ffuf`/`gobuster` vhost fuzzing).
  - Audit external DNS zones and web server virtual host configurations periodically to detect dangling CNAMEs or redirects pointing to unclaimed third-party cloud endpoints (AWS S3, GitHub Pages, Azure, Heroku).
- **Mitigation:**
  - Decommission DNS records and web server redirect rules before or immediately upon deleting associated cloud storage buckets or third-party hosted services.
  - Restrict internal or administrative virtual hosts (such as `portal` and `support` endpoints) at the network/firewall level or require VPN/mTLS authentication rather than exposing them on public-facing interfaces.

## Key Takeaways
- **Always baseline before fuzzing:** Measure the status code, word count, and byte size of a guaranteed-invalid `Host:` header (`-fs 0`) so `ffuf` filters out default fallback responses accurately.
- **Include response headers (`curl -i`):** Redirect responses (`301`/`302`) frequently carry `0`-byte bodies; omitting `-i` hides the `Location:` header where critical endpoints or flags reside.
- **Clean up cloud references:** Subdomain takeover occurs whenever a trusted domain still points to an unclaimed external resource—always remove DNS and virtual host bindings when retiring cloud infrastructure.

## References
- TryHackMe Room: *TakeOver*
- OWASP Web Security Testing Guide: *Testing for Subdomain Takeover (`WSTG-CONF-10`)*
