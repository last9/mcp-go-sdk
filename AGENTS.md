# Engineering guidance

- Route every operation family through one outcome classifier, covering invalid parameters, uncoded errors, cancellation, and deadlines on client and server spans.
- Allowlist standard taxonomy values, and exporter-test supported and unsupported methods across client and server spans and metrics.
- Gate every attribute carrying user data behind the existing capture opt-out, and test opt-out behavior on spans and metrics in both directions.
- Assert literal span names for targeted and untargeted operations; shared helpers can reproduce production naming bugs.
- Retain negotiated connection metadata as telemetry-only state for legacy requests. Keep telemetry fallbacks out of session identity, and test legacy exporters and anonymous-session isolation.
