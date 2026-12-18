<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/gravitywell-banner-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/gravitywell-banner-light.png">
    <img alt="HELIOSPHERE SECURITY GRAVITYWELL" src="assets/gravitywell-banner-dark.png" width="100%">
  </picture>
</p>

# gravitywell

Multi-tenant, DNS-pinned, Redis-policed HTTP/HTTPS `CONNECT` and Tor SOCKS5 egress proxy written
in slim Rust (`#![forbid(unsafe_code)]`, hard cap ≤18 crates, no `tokio`).

- **License:** [GPL-3.0-only](LICENSE)
- **Contract:** [docs/CONTRACT.md](docs/CONTRACT.md)
