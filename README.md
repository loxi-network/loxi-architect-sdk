# loxi-architect-sdk

Generic Rust SDK for independent domain Architects: exact, read-only discovery,
explicit offer selection, signed admission, historical status/cancel/settlement,
recovery and privileged data operations. No domain-specific execution, ranking,
fallback, payment integration or automatic retry.

The [contract and offline integration matrix](docs/ARCHITECT-SDK-V1.md)
describe the current implementation. Core is pinned to the approved Git commit;
Grid is a dev-only integration dependency. No production transport, Node
authority, recovery custody or data provider is included.
