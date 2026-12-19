# Changelog

All notable changes to **CleanPoC – HTTP Request Sanitiser & Exporter** are documented in this file.

## [1.0.1] - 2026-12-19

### Changed
- Updated extension display name to **`CleanPoC – HTTP Request Sanitiser & Exporter`** across `CleanPoCExtension` (`api.extension().setName`), JAR manifest, and documentation per PortSwigger BApp Store review feedback so visitors can immediately understand its purpose (keeping the Suite tab caption compact as `CleanPoC`).

## [1.0.0] - 2026-12-19

### Added
- **Montoya API Extension (`CleanPoCExtension`)**: Modern Burp Suite extension (offline-first, JVM 17 bytecode, `montoya-api:2025.12` compile-only) with Suite tab, right-click `Send to CleanPoC` context menu (Proxy, Repeater, Intruder, Target, Logger), binary response detection, bounded daemon worker pool, and clean `ExtensionUnloadingHandler`.
- **Modular 8-Rule Redaction Engine**: Individually toggleable rules for Authorization/Bearer tokens, Cookies & `Set-Cookie` (preserving RFC 6265 attributes), API Keys & Secrets (headers, form/JSON fields, cloud provider keys), URL Query Secrets (`access_token=`, `code=`, `secret=`, `password=`, `token=`), partial Email masking, JWTs in JSON/Body, Private/Internal IPv4 (default OFF), and live-validated Custom Regex.
- **Deterministic Secret Aliasing (`Consistent Aliases`)**: Default-ON SHA-256 hash aliasing (`[COOKIE_#A1F]`, `[JWT_#B4C]`, `[API_KEY_#9F2]`) so identical credentials produce identical aliases across captures (ideal for BOLA/IDOR reporting) while distinct tokens get distinct aliases; toggleable to generic `[REDACTED_*]` labels.
- **Manual Text Selection Redaction (`Redact Selection`)**: Per-capture literal redaction via toolbar button or preview right-click menu (`[REDACTED]`), with **Undo Last** and **Clear Manual** controls.
- **Safe JSON Pretty-Printing & Large Body Truncation**: Zero-dependency RFC-8259 2-space JSON formatter (default ON, preserving escapes, key order, and 64-bit numbers while leaving malformed/non-JSON bodies untouched) and a `Truncate Large Bodies` toggle (200-line cap in Preview/PNG with `... [truncated N lines]`).
- **Pre-Export Leak Guard Banner**: Zero-latency scanner on redacted output that surfaces a compact amber warning bar whenever unmasked secrets remain (e.g., after disabling a rule), with 1-click rule re-enable.
- **Forced Light-Mode Print-Ready Preview & 1-Click Exporters**:
  - `Copy Markdown` with dynamic backtick code fencing and redacted target metadata.
  - `Copy HTML` with strict HTML escaping, self-contained inline CSS, and dual rich-HTML/plain-text clipboard flavors.
  - `Copy cURL` with POSIX single-quote escaping, `--data-raw`, hop-by-hop header stripping (`Content-Length`, `Transfer-Encoding`, `Connection`), and spoofed `Host` preservation.
  - `Save PNG` and `Copy PNG to Clipboard` via a configurable `1x`/`2x` high-DPI Java2D Light-Mode renderer with optional Finding Title/ID banner, line numbers, rose redaction pills, and amber cross-token proof highlights.
- **Offline Persistent Preferences**: Saves all rule toggles, `Pretty-print JSON`, `Consistent Aliases`, `Truncate Large Bodies`, `Include Response`, custom regex defaults, and PNG scale via Montoya `api.persistence().preferences()`.
- **CI/CD & Test Suite**: 29 JUnit 5 tests and GitHub Actions workflow (`.github/workflows/build.yml`) verifying JAR hygiene (`0` `burp/*` entries, JVM 17 bytecode) and publishing release artifacts on `v*` tags.
