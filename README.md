# loxi-architect-sdk

Generic Rust SDK for independent domain Architects: exact, read-only discovery,
explicit offer selection, signed admission, historical status/cancel/settlement,
recovery and privileged data operations. No domain-specific execution, ranking,
fallback, payment integration or automatic retry.

The privileged `ConsumerSession` supports pretask operation/schema discovery,
explicit scoped handles, preparation and original-request historical readback.
It is domain-neutral and does not require a Coordinator. Registered definitions,
data materialization, durable intent and publication evidence are supplied only
by the existing authenticated host boundaries.

The [contract and offline integration matrix](docs/ARCHITECT-SDK-V1.md)
describe the current implementation. Core is pinned to the approved Git commit;
Grid is a dev-only integration dependency. No production transport, Node
authority, recovery custody or data provider is included.

Development and QA use the exact Rust 1.100.1 toolchain pinned in
`rust-toolchain.toml`. Install it explicitly without changing the global
default; use the existing Cargo cache with locked, offline resolution.
