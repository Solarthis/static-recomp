# Win64 to ARM64 static recompilation experiments

An experimental offline compiler and test suite for Apple Silicon. This snapshot contains source, original test fixtures and aggregate compatibility measurements. It does not contain a playable game or game assets.

Start with [registry v3](registry-v3/README.md), [Metal verification](v3-metal/README.md) and the [strict coverage report](v3-coverage/aggregate_report_v3_strict.json). The 874 complete dependency graphs out of 5,000 sampled ranges measure compilation coverage only. Startup and full application linking remain unresolved.

Run individual test suites sequentially. Some earlier experiments depend on locally generated fixtures or external tools.
