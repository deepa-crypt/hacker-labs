# Neighbour - Insecure Direct Object Reference (IDOR) Report

| Field | Detail |
| :--- | :--- |
| **Platform** | TryHackMe |
| **Room / Challenge** | Neighbour |
| **Category** | Web Security / Access Control (IDOR) |
| **Difficulty** | Easy |
| **Tools** | Web Browser (`Ctrl+U` View Source) |
| **Artifacts** | Web application (`index.php`, `profile.php`) |
| **Date completed** | 2026-12-03 |
| **Status** | Completed |

## Objective
Exploit an Insecure Direct Object Reference (IDOR) vulnerability in the Authentication Anywhere web application to bypass horizontal/vertical access controls and retrieve the `admin` user's secret flag.

## Lab Environment
- **Platform:** TryHackMe lab machine (`http://<TARGET_IP>`) accessed via browser
- **Files provided:** Live web application featuring a login page (`/index.php`) and user profile viewer (`/profile.php`)
- **Constraints:** Standard web interaction; raw flag values are redacted per TryHackMe publishing rules

## Background
Insecure Direct Object Reference (IDOR) occurs when an application uses user-supplied input (such as a URL query parameter like `?user=`) to access internal objects or database records directly without verifying whether the authenticated session is authorized to view that resource. When combined with sensitive comments left in client-side HTML source code, attackers can enumerate valid usernames and manipulate URL parameters to access restricted accounts.

## Investigation

### Enumeration
- **Method:** Navigated to `http://<TARGET_IP>` and inspected the client-side HTML source code using `Ctrl+U`.
- **Evidence:**
  - The login form submitted credentials via `POST` to `/index.php`.
  - An HTML comment inside the form disclosed both temporary credentials and a target username:
    ```html
    <!-- use guest:guest credentials until registration is fixed. "admin" user account is off limits!!!!! -->
    ```
- **Result:** Discovered valid guest credentials (`guest:guest`) and confirmed the existence of a privileged `admin` account.

### Exploitation
- **Method:** Authenticated with `guest:guest` on `/index.php`, observed the redirect to `/profile.php?user=guest`, and manually modified the `user` query parameter in the browser address bar to `admin`.
- **Evidence:**
  - Requesting `http://<TARGET_IP>/profile.php?user=admin` loaded the administrator's profile page directly without authorization errors.
  - The `admin` profile page displayed the target secret flag (`[REDACTED]`).
- **Result:** Bypassed access control via parameter tampering and retrieved the `admin` user's flag.

## Findings

| # | Item | Location / Source | Result |
| :--- | :--- | :--- | :--- |
| 1 | Disclosed guest credentials | `http://<TARGET_IP>/index.php` (HTML comment) | `guest:guest` |
| 2 | Target privileged username | `http://<TARGET_IP>/index.php` (HTML comment) | `admin` |
| 3 | IDOR vulnerable endpoint | `http://<TARGET_IP>/profile.php?user=admin` | Unauthorized access to `admin` profile |
| 4 | Admin profile secret | `http://<TARGET_IP>/profile.php?user=admin` | `[REDACTED]` |

## Analysis
The vulnerability stems from two combined weaknesses:
1. **Sensitive Information Exposure in HTML Comments:** Leaving developer notes with valid credentials (`guest:guest`) and high-value usernames (`admin`) inside production HTML allowed immediate enumeration without brute-forcing.
2. **Missing Server-Side Authorization Check (IDOR):** When `/profile.php` processed the `user` GET parameter, it trusted the client-supplied value to render profile data rather than binding the profile lookup to the authenticated user's server-side session (`$_SESSION['username']`). Changing `user=guest` to `user=admin` therefore granted full read access to another user's profile.

## Detection and Mitigation
- **Detection:**
  - Monitor web server access logs for authenticated sessions requesting `/profile.php?user=<target>` where the `user` parameter does not match the active session identity.
  - Deploy Web Application Firewall (WAF) or SIEM anomaly rules to flag sequential or privilege-targeted parameter tampering (`user=admin`, `id=1`, etc.).
- **Mitigation:**
  - **Enforce Server-Side Session Authorization:** Retrieve profile data using the server-side session identifier (`$_SESSION['user_id']` or `$_SESSION['username']`) rather than trusting client-controlled URL parameters, or verify ownership/role permissions before returning records.
  - **Remove Production HTML Comments:** Strip developer comments, debug hints, and temporary credentials from client-facing source code prior to deployment, and disable temporary guest accounts once registration is restored.

## Key Takeaways
- **Always inspect client-side source (`Ctrl+U`):** Developers frequently leave credentials, endpoints, and usernames inside HTML comments during testing.
- **Test URL parameters for IDOR:** Any query parameter referencing a username, ID, or filename (`?user=`, `?id=`, `?file=`) should be tested by substituting known or privileged identifiers while logged into a low-privileged account.
- **Never trust client input for access control:** Authorization decisions must always be validated against server-side session state, never URL parameters.

## References
- TryHackMe Room: *Neighbour*
- OWASP Top 10: *A01:2021 – Broken Access Control*
