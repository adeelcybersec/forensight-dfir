# Detection logic

Every event is normalised to `NetEvent(ts, src_ip, dst_ip, src_port, dst_port, transport, tcp_flags, length)`.
A **connection attempt** is TCP with SYN set and ACK unset. Correlation rules group events into
`WINDOW_SECONDS` buckets (default 60).

- **Port scan (T1046):** distinct destination ports per (src, dst, window) from SYNs or UDP ≥ 15.
  Severity is critical at 4× the threshold.
- **Host sweep (T1018/T1046):** distinct hosts per (src, port, window) ≥ 15.
- **Brute force (T1110):** SYNs per (src, dst, auth port, window) ≥ 10. A full TCP handshake is needed
  per login try, so SYN count approximates attempts. Established sessions do not count.
- **SYN flood (T1498.001):** SYNs per (dst, port, window) ≥ 200. With ≥ 20 distinct sources it becomes
  *distributed*, and no single source is blamed because sources are often spoofed.
- **Intel match (T1071, best fit):** any packet to or from an unexpired feed IP; one alert per conversation.
- **Sigma rules (`rules/sigma/`):** standard Sigma YAML, parsed by pySigma; ForenSight evaluates the parsed
  condition tree per event, then aggregates hits per (rule, src, dst, port).
- **ML:** see [MODEL_CARD.md](MODEL_CARD.md).

Known evasions: slow scans (below threshold per window), scans spread across many sources, and anything
inside encrypted payloads.
