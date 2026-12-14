# Fool's Mate - Web API Request Manipulation Report

| Field | Detail |
| :--- | :--- |
| **Platform** | TryHackMe |
| **Room / Challenge** | Fool's Mate |
| **Category** | Web / API Manipulation |
| **Difficulty** | Easy |
| **Tools** | Burp Suite (Proxy and Repeater) |
| **Artifacts** | Web application (`Endgame Trainer`, `POST /api/move` endpoint) |
| **Date completed** | 2026-12-14 |
| **Status** | Completed |

## Objective
Intercept and modify client-side API move requests in the Endgame Trainer chess application using Burp Suite to achieve checkmate and retrieve the challenge flag.

## Lab Environment
- **Platform:** TryHackMe target web application (`http://<TARGET_IP>`) proxied through Burp Suite
- **Files provided:** Live web interface (`Endgame Trainer`) presenting a mate-in-one chess puzzle (White to move) backed by a JSON REST API
- **Constraints:** Black-box web interaction; raw flag strings are redacted per TryHackMe publishing guidelines

## Background
Modern web applications frequently decouple frontend user interfaces from backend state transitions via JSON API endpoints. When a frontend relies on client-side UI restrictions without enforcing complete server-side move validation or session integrity, an analyst can intercept outgoing API requests using a web proxy (such as Burp Suite) and directly submit modified JSON payloads via Repeater to trigger privileged or winning states.

## Investigation

### Enumeration

1. **Intercepting the API Move Request**
- **Method:** Configured the browser to route traffic through Burp Suite Proxy, made an initial move on the Endgame Trainer chessboard (`f2` to `f4`), and captured the resulting HTTP request before forwarding it to Burp Repeater.
- **Evidence:**
  - Making a move triggered a `POST` request to `/api/move` containing source and destination board coordinates in JSON format:
    ```json
    {
      "from": "f2",
      "to": "f4"
    }
    ```
- **Result:** Identified the backend API endpoint (`/api/move`) and JSON schema responsible for processing board moves.

### Exploitation

2. **Modifying JSON Move Parameters in Burp Repeater**
- **Method:** Replaced the intercepted `from` and `to` coordinates in Burp Repeater with the winning checkmate coordinates (`a1` to `a8`) and sent the modified `POST /api/move` request directly to the server.
- **Evidence:**
  - Modified JSON payload submitted:
    ```json
    {
      "from": "a1",
      "to": "a8"
    }
    ```
  - The server responded with `HTTP 200 OK` and confirmed checkmate along with the flag:
    ```json
    {
      "ok": true,
      "move": "a1a8",
      "fen": "R5k1/5ppp/8/8/8/8/5PPP/6K1 b - - 1 1",
      "status": "checkmate",
      "turn": "b",
      "winner": "white",
      "flag": "[REDACTED]"
    }
    ```
- **Result:** The backend processed the out-of-band Repeater request (`"ok": true`, `"status": "checkmate"`, `"winner": "white"`) and returned the flag in the JSON response body even though the browser UI did not visually refresh.

## Findings

| # | Item | Location / Source | Result |
| :--- | :--- | :--- | :--- |
| 1 | Move submission API endpoint | Burp Suite Proxy (`Endgame Trainer`) | `POST /api/move` |
| 2 | Checkmate move payload | Burp Repeater (`POST /api/move`) | `{"from": "a1", "to": "a8"}` -> `HTTP 200 OK` (`"status": "checkmate"`) |
| 3 | Resulting board state (FEN) | `POST /api/move` JSON response | `R5k1/5ppp/8/8/8/8/5PPP/6K1 b - - 1 1` |
| 4 | Challenge flag | `POST /api/move` JSON response (`flag` key) | `[REDACTED]` |

## Analysis
Rather than restricting interaction solely to browser UI clicks, inspecting traffic through Burp Suite exposed the underlying `POST /api/move` JSON API. Modifying the `from` and `to` square parameters directly in Burp Repeater allowed direct submission of the `a1` to `a8` rook checkmate move. Because Repeater communicates directly with the server outside the browser's DOM rendering loop, the visual chessboard in the browser remained unchanged, while the raw HTTP response confirmed `"ok": true`, updated the FEN board state, declared `"winner": "white"`, and disclosed the flag.

## Detection and Mitigation
- **Detection:**
  - Monitor API access logs for out-of-sequence state transitions, anomalous `User-Agent` headers, or repeated direct `POST /api/move` requests lacking expected browser referrer/telemetry patterns.
- **Mitigation:**
  - **Enforce Server-Side Game State & Move Validation:** Validate every submitted move against the server's authoritative session board state (FEN), verifying piece ownership, turn order, and legal move rules before updating game status.
  - **Bind Moves to Authenticated Sessions & CSRF Tokens:** Associate active puzzle instances with server-side session tokens and anti-CSRF nonces to prevent replay or arbitrary state manipulation.

## Key Takeaways
- **Look beyond the browser UI:** Frontend interfaces are simply clients for backend APIs; intercepting requests in Burp Suite often reveals clean JSON endpoints that can be tested directly in Repeater.
- **Inspect raw HTTP responses:** Out-of-band requests sent via Repeater will not update the browser's visual DOM, so always examine the raw response body (`JSON`, headers, status codes) for flags or state changes.

## References
- TryHackMe Room: *Fool's Mate*
