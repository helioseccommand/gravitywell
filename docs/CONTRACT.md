# gravitywell Wire & Redis Contract (v1)

OCI replacement for `infra/egress-proxy` (Compose service stays `egress-proxy`):

- **Listeners:** HTTP/HTTPS `CONNECT` and absolute-URI plain HTTP proxy on `:3128` (`PROXY_PORT`), Prometheus `/metrics` on `:9109` (`METRICS_PORT`, bounded to 8 concurrent scrapes).
- **Container & runtime:** Static `musl` binary (`x86_64` / `aarch64`) in a shell-free `FROM scratch` image running as `USER 65532:65532` (compatible with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges: true`). Set `init: true` in Compose so PID 1 forwards `SIGTERM` cleanly without adding `unsafe` or signal crates (hard cap ≤18 crates).
- **Built-in subcommands:**
  - `gravitywell healthcheck` — TCP loopback probe on `PROXY_PORT` (2s timeout) + `/etc/resolv.conf` check (`NO EXTERNAL NAMESERVERS`).
  - `gravitywell check-ca [--require] [--sha256]` — verifies `SSL_CERT_FILE` is a readable, non-empty regular PEM certificate file (≤16 MiB, rejects `PRIVATE KEY-----`). Succeeds when unset/empty unless `--require` is passed; `--sha256` prints the lowercase SHA-256 hex digest.
- **Redis contract:** Plaintext `redis://` (with optional ACL `user:pass` / `:pass`, DB index, and 60s idle pool eviction; `rediss://` TLS is intentionally unsupported). Keys: `agent:egress:policy:<run_id>`, `agent:egress:events:<run_id>` (maxlen ~2000, TTL 7200s), `agent:egress:denied:<run_id>` (maxlen ~5000, TTL 7200s), `agent:egress:<run_id>:{allowed,blocked,bytes,internal_bytes,model_bytes}`, `agent:run:cancel:<run_id>` (`egress_cap`, retried idempotently on stale connections).
- **Host normalization:** Policy matching is ASCII/A-label only (no IDNA encoding of Unicode entries in policy blobs, keeping the crate count ≤18). Request targets are validated as ASCII hostnames or IP literals before evaluation.
- **Tor SOCKS5 (deferred):** `TOR_SOCKS_HOST`/`TOR_SOCKS_PORT` with `IsolateSOCKSAuth` `(run_id, "heliosphere-run")`; gated by `HELIOSPHERE_TOR_ENABLED` (legacy alias `AEGIS_TOR_ENABLED`), fail-closed when unset. Further Tor/SOCKS5 parity hardening is deferred pending potential extraction into a secondary component.
