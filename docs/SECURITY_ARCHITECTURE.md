# SentinelRE — Security Architecture & Safeguards

## 1. Strict Non-Execution Policy on Host
SentinelRE **never executes, compiles, imports, or dynamically loads** uploaded binaries, documents, scripts, or repository archives on the host machine.
- All uploads are read strictly as inert raw byte streams (`bytes`) in Python.
- Samples are stored in `backend/data/quarantine/<sha256>.quarantine` using non-executable `.quarantine` extensions.
- Dynamic behavioral execution is delegated solely to an isolated Hyper-V **Sandbox VM** attached to a `Private` Virtual Switch (`SentinelRE-Isolated`) with clean baseline snapshot rollback.

## 2. Archive & File Upload Defenses
- **Size Guards**: Enforces `max_upload_bytes` (default 50 MB) and `max_dataset_upload_bytes` (250 MB).
- **Zip-Slip Prevention**: Every ZIP member entry is validated to reject leading slashes, Windows drive colons, `..` traversal path components, and Unix symlink attributes (`0o120000`).
- **Zip-Bomb Prevention**: Tracks cumulative uncompressed bytes (`max_zip_uncompressed_bytes = 100 MB`) and maximum archive member count (`max_zip_files = 500`) prior to extraction.

## 3. SSRF & Outbound Fetch Controls
- URL & Remote Repository fetchers permit only `http://` and `https://` schemes.
- Hostnames and resolved IP addresses are verified against loopback (`127.0.0.0/8`, `::1`), RFC 1918 private ranges, link-local (`169.254.0.0/16` including cloud metadata `169.254.169.254`), multicast, and reserved ranges before issuing HTTP requests (`is_safe_public_url`).
- HTTP redirect chains are traced hop-by-hop (`follow_redirects=False`) with SSRF validation on every redirect `Location` target.

## 4. Localhost Binding & CORS Isolation
- Backend listens on `127.0.0.1:8000` (not `0.0.0.0` by default).
- CORS origins are explicitly restricted to local `localhost` / `127.0.0.1` ports (`5173`, `4173`, `8000`).

## 5. Ethical & Legal OSINT Boundaries
- SentinelRE queries only unauthenticated, publicly accessible endpoints (`crt.sh`, `rdap.org`, public DNS, public GitHub Search API, and open community feeds such as URLhaus, Feodo Tracker, and OpenPhish).
- It never attempts credential stuffing, authentication bypass, paywall circumvention, CAPTCHA solving, or unauthorized intrusion.

## 6. Investigation Provenance & Audit Trail
Every case maintains an append-only `audit_logs` timeline plus `data_status` indicators (`real_observed`, `generated_query`, `unavailable`, `blocked_ssrf`, `blueprint_manifest`) ensuring analysts always distinguish real observed telemetry from unavailable upstream data.
