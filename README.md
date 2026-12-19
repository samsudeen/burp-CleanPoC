# CleanPoC – HTTP Request Sanitiser & Exporter

**CleanPoC – HTTP Request Sanitiser & Exporter** is a lightweight, offline-first **Burp Suite** extension built on the modern **Montoya API** that transforms raw HTTP requests and responses into sanitized, print-ready penetration-testing proofs of concept (PoCs) in one click.

## Problem Solved

During penetration tests and bug bounty reporting, turning a raw Burp Suite request/response into clean client evidence is tedious and error-prone:

- Screenshots taken directly from Burp's Dark Mode look muddy when pasted into white Word/PDF/Confluence reports.
- Manually redacting JWTs, session cookies, API keys, OAuth codes, PII, and client-specific identifiers in image editors wastes time and risks leaking live credentials into reports or tickets.
- Giant minified JSON payloads and 10,000-line responses make evidence unreadable without manual cleanup.

**CleanPoC** solves this inside Burp Suite with zero external tools and zero network calls: right-click any HTTP traffic, redact secrets automatically with deterministic SHA-256 aliases (or by selecting text directly), catch any missed secrets with the pre-export **Leak Guard**, highlight the vulnerable proof in print-safe amber, and export as **Markdown**, **HTML**, **redacted `cURL`**, or a **high-DPI Light-Mode PNG** in one click.

## Demo

> **60-Second Demo GIF (Coming Soon)**
>
> Replace this block once recorded:
> ```markdown
> ![CleanPoC 60-Second Walkthrough](docs/cleanpoc-demo.gif)
> ```
>
> Suggested capture flow: Right-click in Burp Repeater -> **Send to CleanPoC** -> Pretty-printed JSON + deterministic `[JWT_#...]` / `[COOKIE_#...]` aliases -> Select client ID -> **Redact Selection** -> Type vulnerable parameter in **Highlight Keyword** -> Toggle off Email to show **Leak Guard** 1-click re-enable -> **Copy PNG to Clipboard** or **Copy cURL** -> Paste directly into a report.

## Features

- **Right-Click Capture Anywhere:** Send single editor messages or multi-row table selections from Proxy, Repeater, Intruder, Target, or Logger via **Send to CleanPoC**.
- **Toggleable Built-In Redaction Rules:**
  1. **Authorization / Bearer Tokens** *(Default: ON)* — Masks `Bearer`, `Basic`, `Api-Key`, `Token`, and `Proxy-Authorization` values.
  2. **Cookies & Set-Cookie** *(Default: ON)* — Masks cookie values while preserving cookie names and `Set-Cookie` attributes (`Path`, `HttpOnly`, `Secure`, `SameSite`).
  3. **API Keys & Secrets** *(Default: ON)* — Masks common headers (`X-API-Key`, `X-Auth-Token`, `X-CSRF-Token`, etc.), sensitive JSON/form fields, and cloud/SaaS provider tokens.
  4. **URL Query Secrets** *(Default: ON)* — Masks sensitive query parameters (`access_token=`, `code=`, `secret=`, `password=`, `token=`) in request lines, `Location`/`Referer` headers, and embedded URLs.
  5. **Email Addresses** *(Default: ON)* — Partially masks emails (`alice.smith@client.com` -> `a***@client.com`) without touching retina asset names (`logo@2x.png`).
  6. **JWTs in JSON / Body** *(Default: ON)* — Masks compact JSON Web Tokens anywhere in the HTTP message.
  7. **Private / Internal IPv4** *(Default: OFF)* — Optionally masks RFC 1918 addresses (`10.x.x.x`, `172.16-31.x.x`, `192.168.x.x`) while preserving port suffixes.
  8. **Custom Regex Rule** — Live-validated user regex with customizable literal replacement label.
- **Deterministic Secret Aliasing (`Consistent Aliases`):** Enabled by default—replaces secrets with short SHA-256 hash aliases (`[COOKIE_#A1F]`, `[JWT_#B4C]`, `[API_KEY_#9F2]`) so identical credentials produce the exact same alias across captures while distinct tokens get different aliases. Ideal for proving BOLA/IDOR (User A vs User B) without leaking raw tokens; toggle OFF for generic `[REDACTED_*]` labels.
- **Pre-Export Leak Guard Banner:** Runs automatically on the redacted output during every preview refresh; if unmasked secrets (JWTs, Bearer headers, AWS/API keys, cookies, query secrets, emails, or PEM private keys) remain—for example after disabling a rule—displays a compact amber warning bar with a 1-click button to re-enable the matching rule(s).
- **Manual Text Selection Redaction (`Redact Selection`):** Highlight any client-specific company name, internal ID, or account number in the preview pane and click **Redact Selection** (or right-click -> **Redact Selection**) to mask it as `[REDACTED]` across Preview, Markdown, HTML, cURL, and PNG for that capture (with **Undo Last** / **Clear Manual** controls).
- **Safe JSON Pretty-Printing (`Pretty-print JSON`):** Zero-dependency RFC-8259 JSON formatter (default ON) that indents valid JSON bodies with 2 spaces before redaction while preserving key order, escapes, and 64-bit numbers—leaving malformed or non-JSON bodies untouched.
- **Truncate Large Bodies (`Truncate Large Bodies`):** Caps Preview and PNG bodies at 200 lines with a clear `... [truncated N lines]` marker so oversized responses remain readable, while Markdown/HTML exports keep full evidence.
- **Proof Highlighting:** Case-insensitive amber/yellow highlight across syntax token boundaries in Preview, HTML, and PNG exports.
- **Forced Light-Mode Print-Ready Preview & 1-Click Exports:**
  - **Copy Markdown** — Clean report Markdown with dynamic safe code fences.
  - **Copy HTML** — Strictly HTML-escaped, self-contained inline-CSS snippet (copies both rich HTML and plain-text clipboard flavors).
  - **Copy cURL** — Shell-safe POSIX single-quote escaped `curl` command with redacted URL, headers, and `--data-raw` body (omitting replay-breaking hop-by-hop headers like `Content-Length`).
  - **Save PNG / Copy PNG to Clipboard** — Crisp `2x` (High-DPI) or `1x` (Standard) Java2D Light-Mode code-block screenshots with optional Finding Title/ID banner.
- **Offline Persistent Preferences:** Saves rule toggles, `Pretty-print JSON`, `Consistent Aliases`, `Truncate Large Bodies`, `Include Response`, custom regex defaults, and `1x`/`2x` PNG scale across Burp restarts via Montoya `api.persistence().preferences()`.

## Building from Source

Requires **JDK 17+** (compiles JVM 17 bytecode compatible with Burp Suite's bundled JRE 17, 21, and 25).

### Linux / macOS
```bash
./gradlew clean test shadowJar
```

### Windows (PowerShell)
```powershell
.\gradlew.bat clean test shadowJar
```

The single deployable fat JAR (bundling Kotlin stdlib and excluding `montoya-api`) is generated at:
```text
build/libs/CleanPoC.jar
```

## Loading in Burp Suite

1. Open **Burp Suite** (Professional or Community Edition, Montoya API supported).
2. Navigate to **Extensions -> Installed** and click **Add**.
3. Set **Extension type** to **Java**.
4. Select `build/libs/CleanPoC.jar` and click **Next**.
5. Verify `CleanPoC – HTTP Request Sanitiser & Exporter loaded (Montoya API, offline-first).` appears in the Output tab and the **CleanPoC** Suite tab is active.

## Security & Offline-First Guarantee

- **Zero Network Traffic & Zero Telemetry:** CleanPoC makes no outbound HTTP/DNS requests, loads no external fonts or CSS CDNs, and writes no external config files on disk (preferences use Burp's local `api.persistence().preferences()`).
- **Untrusted Input Hardening:**
  - All HTTP headers, URLs, titles, and bodies are strictly HTML-escaped in HTML exports.
  - Swing `JLabel`s and `JTable` cell renderers explicitly disable Swing HTML parsing (`html.disable = true`) to prevent UI HTML injection or unintended image fetches.
  - The live preview renders plain text via `DefaultStyledDocument` (never `text/html`).
  - Binary responses are automatically detected and safely summarized instead of rendered as raw bytes.
- **Thread Safety & Clean Unload:** All capture snapshotting, formatting, redaction, preference writes, and PNG rendering execute off the Swing EDT and Proxy threads on a bounded daemon `ThreadPoolExecutor`, which shuts down cleanly alongside all Swing timers inside `ExtensionUnloadingHandler`.

## Project Layout

```text
.github/workflows/build.yml                 # CI test, JAR verification, and tag release workflow
src/main/kotlin/com/cleanpoc/
├── CleanPoCExtension.kt                    # Montoya BurpExtension entry point, context menu, unloading handler
├── model/PoCCapture.kt                     # Immutable capture (with per-capture manual redactions) & export options
├── format/BodyPrettyPrinter.kt             # Zero-dependency RFC-8259 JSON pretty-printer & body line truncator
├── redaction/
│   ├── SecretAliasGenerator.kt             # Deterministic SHA-256 secret aliasing ([JWT_#B4C], [COOKIE_#A1F])
│   ├── RedactionRule.kt                    # 8 built-in rules + per-capture ManualSelectionRedactionRule
│   ├── RedactionEngine.kt                  # Stateless thread-safe formatting & redaction pipeline
│   └── LeakGuardScanner.kt                 # Zero-latency pre-export unredacted secret detector
├── settings/CleanPoCSettings.kt            # Offline Montoya api.persistence().preferences() store
├── export/
│   ├── HttpSyntaxTokenizer.kt              # Shared Light-Mode palette, HTTP/JSON tokenizer, cross-span highlighter
│   ├── MarkdownExporter.kt                 # Safe fenced Markdown exporter
│   ├── HtmlExporter.kt                     # Escaped, self-contained inline-CSS HTML exporter
│   ├── CurlExporter.kt                     # POSIX single-quote escaped redacted cURL exporter
│   └── PngExporter.kt                      # Configurable 1x/2x Java2D BufferedImage PNG renderer
└── ui/CleanPoCTab.kt                       # Swing Suite Tab with forced Light-Mode preview & selection redaction
```
