# Proxy connection errors

This fork uses the wreq v0.16.5 CONNECT metadata patch, pinned to an immutable Git revision via Cargo's crates.io patch (also used by wreq-util). Versioned releases download this fork's checksum-verified NIFs; the upstream 0.8.2 binaries do not contain these changes. Development builds use `CLOAKED_REQ_BUILD=1` and require Rust 1.98 or newer and native build dependencies. No upstream release or Hex package is published.

Proxy setup failures are returned as `%CloakedReq.AdapterError{error: %CloakedReq.Error{type: :proxy_connect_error, details: details}}`. Details include the status when known, phase (connect_response or proxy_connect), kind, and headers for rejected CONNECT responses. Header values are raw binaries grouped by lowercase header name, with repeated values retained. They may be sensitive; do not blindly log details. A normal HTTP response (including a website 407) remains a Req.Response. The status of a plain HTTP forwarding proxy's response cannot be reliably distinguished from a target response by this interface.

Req's built-in retries for ordinary transport errors remain unchanged. Proxy connection errors deliberately retain the richer AdapterError and are not automatically retried. Post-CONNECT connection identity and correlation are not part of this change.
