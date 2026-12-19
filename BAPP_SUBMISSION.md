# PortSwigger BApp Store Submission — CleanPoC – HTTP Request Sanitiser & Exporter

## Extension Name
**CleanPoC – HTTP Request Sanitiser & Exporter**

## Short Summary (One-Liner)
Turn raw Burp Suite HTTP requests and responses into sanitized, print-ready Light-Mode Proofs of Concept (Markdown, HTML, redacted `cURL`, and 2x-DPI PNG) in one click—100% offline.

## Problem Solved
Penetration testers and bug bounty hunters spend hours converting raw Burp Suite traffic into clean, client-safe report evidence:
- Dark-mode Burp screenshots look muddy and consume heavy ink when pasted into white Word, Google Docs, Confluence, or PDF pentest reports.
- Manually redacting JWTs, session cookies, API keys, OAuth codes, emails, and client-specific IDs in external image editors is slow and risks accidentally leaking live credentials into reports or issue trackers.
- Generic `[REDACTED]` labels destroy correlation in BOLA/IDOR findings where the reader needs to verify that User A's token accessed User B's resource.
- Minified JSON payloads and oversized responses require manual formatting before they are legible in reports.

**CleanPoC** solves this natively inside Burp Suite using the modern **Montoya API**, without external tools or cloud services.

## Key Capabilities & Workflow
1. **Capture:** Right-click any request/response in Proxy, Repeater, Intruder, Target, or Logger (editor view or multi-row table selection) and choose **Send to CleanPoC**.
2. **Format & Sanitize:**
   - **Pretty-print JSON** safely formats valid JSON bodies with 2-space indentation before redaction (zero external JSON libraries; leaves malformed/non-JSON bodies untouched).
   - **8 Toggleable Rules** sanitize Authorization headers, Cookies/`Set-Cookie` (preserving RFC 6265 attributes), API Keys/Secrets/Cloud tokens, URL Query Secrets (`access_token=`, `code=`, `secret=`, `password=`), Email addresses (partial masking), JWTs, optional Private IPv4 (default OFF), and live-validated Custom Regex.
   - **Consistent Aliases (Default ON)** replaces secrets with deterministic SHA-256 3-hex aliases (`[COOKIE_#A1F]`, `[JWT_#B4C]`) so the same token produces the exact same alias across captures without exposing any bytes of the original secret.
   - **Redact Selection** lets the tester highlight any client-specific string directly in the preview pane and mask it as `[REDACTED]` per capture (with **Undo Last** / **Clear Manual**).
3. **Verify with Leak Guard:** A zero-latency scanner checks the redacted preview for unmasked JWTs, Bearer tokens, AWS/API keys, cookies, query secrets, emails, or PEM private keys and displays an amber warning bar with a 1-click button to re-enable any disabled rule.
4. **Highlight & Export (1 Click):**
   - Enter a vulnerable parameter or indicator in **Highlight Keyword / Param** (highlighted in print-safe amber across Preview, HTML, and PNG) and an optional **Finding Title / ID**.
   - Export via **Copy Markdown**, **Copy HTML** (self-contained inline CSS, dual HTML/plain clipboard flavors), **Copy cURL** (POSIX single-quote escaped, `--data-raw`, hop-by-hop headers omitted), **Save PNG**, or **Copy PNG to Clipboard** (`1x` or `2x` High-DPI crisp Light-Mode code card, regardless of Burp's Dark Mode theme).

## Security, Offline-First & BApp Store Compliance
- **100% Offline, Zero Telemetry:** Makes zero outbound network connections, loads no external fonts/CDNs in HTML exports, and stores preferences exclusively through Burp's local `api.persistence().preferences()`.
- **Untrusted Input Safety:**
  - Strictly HTML-escapes all HTTP headers, URLs, bodies, and user titles in HTML exports.
  - Disables Swing HTML rendering (`html.disable = true`) on every `JLabel`, `JTable` cell renderer, context menu item, and error dialog to prevent Swing HTML injection or SSRF via `<img src=...>`.
  - Uses plain-text `DefaultStyledDocument` (never `text/html`) for the live preview pane.
  - Detects and summarizes binary response bodies automatically and enforces nesting/size caps on JSON formatting and PNG rendering.
- **Thread Safety & Clean Unloading:** Never blocks the Swing EDT or Proxy threads. Uses a bounded daemon `ThreadPoolExecutor` (max 2 threads, bounded queue, core timeout) and registers an `ExtensionUnloadingHandler` that stops all Swing `Timer`s and shuts down worker threads cleanly.
- **Clean Packaging:** Built with Gradle Kotlin DSL + Shadow plugin targeting **JVM 17 bytecode (`major version 61`)** with `net.portswigger.burp.extensions:montoya-api:2025.12` declared strictly as `compileOnly` (`0` `burp/*` entries bundled in `CleanPoC.jar`).

## Target Burp Editions & Requirements
- **Burp Suite Editions:** Professional & Community Edition (any Montoya-capable release).
- **JVM Compatibility:** Compiled to JVM 17 bytecode (runs on Burp's bundled JRE 17, 21, and 25).
- **License:** MIT (`LICENSE` included in repository root).
