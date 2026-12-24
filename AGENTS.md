# Engineering guidance

- Route every operation family, special handlers included, through one helper that sets outcome attributes and span status together; matrix-test success, JSON-RPC errors, invalid parameters, uncoded errors, cancellation, and deadlines on client and server spans, asserting attributes and status together.
- Allowlist standard taxonomy values and keep them separate from legacy classifications; exporter-test supported and unsupported methods with literal values across client and server spans and metrics.
- Gate every attribute carrying user data behind the existing capture opt-out, and test opt-out behavior on spans and metrics in both directions.
- Assert literal span names for targeted and untargeted operations, and literal semantic-convention histogram bounds in exporter tests; shared helpers and production constants can reproduce production bugs.
- Give every production span start the correct client or server kind, and assert span direction through both middleware entry points.
- Retain negotiated connection metadata as telemetry-only state for legacy requests. Keep telemetry fallbacks out of session identity, and test legacy exporters and anonymous-session isolation.
