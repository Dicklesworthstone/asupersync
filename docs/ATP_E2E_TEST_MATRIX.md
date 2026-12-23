# ATP relay, mailbox and swarm tests

Two test files cover these modes. Only the first one runs ATP.

| File | What it runs |
|---|---|
| `tests/audit106_atp_relay_mailbox_swarm.rs` (feature `cli`) | the `asupersync` binary: relay, sender, receiver and donors as separate processes over TCP |
| `tests/atp_mailbox_swarm_e2e.rs` | a model: its peers, its swarm and its relay are types of the test file |

```bash
RCH_REQUIRE_REMOTE=1 rch exec -- env CARGO_TARGET_DIR="${RCH_TARGET_BASE:-${TMPDIR:-/tmp}}/rch_target_atp_relay" \
  cargo test -p asupersync --features cli --test audit106_atp_relay_mailbox_swarm -- --nocapture
```

## What the product test shows

| Behaviour | Test |
|---|---|
| A recipient that is offline fetches the file later; acceptance by the relay is not reported as delivery | `acceptance_1_…` |
| Wrong recipients, exceeded quotas and unsupported modes are refused; a transfer can be cancelled until it is committed | `acceptance_1_…` |
| Corrupt, duplicate and late swarm donors: one verified result, or an error after a bounded number of attempts | `acceptance_2_…` |
| Relay and receiver are killed with SIGKILL and resume; expired transfers are removed | `acceptance_3_…` |
| A transfer id from the network cannot name a path; malformed ids are refused | `hostile_transfer_ids_are_refused_and_delete_nothing` |
| The relay's store and its connections contain no 16 bytes of the content, not the file name and not the digest, neither as they are nor as hex | `intermediary_neither_stores_nor_sees_content_name_or_digest` |

The last test also sends the same file through a client that does not seal it, and must then find all
three. The search compares bytes. It says nothing about what sizes and times reveal, or about the
strength of the encryption.

## What the model does not show

`tests/atp_mailbox_swarm_e2e.rs` was written before the product had a relay. Its relay is a `HashMap`
that stores the bytes it is given, and nothing in it calls ATP. A green run says nothing about ATP,
although it prints "Relay never accesses plaintext" and similar lines. These behaviours appear only
there, so they are **not proven** for the product:

- rarest-first piece selection and trust scores
- eviction from a cache
- peers that join and leave during a transfer
- capability-scoped seeding and its revocation
- redaction in logs

`scripts/ci/generate_matrix.py` lists what the other ATP lanes prove and do not prove. Open work is in
`asupersync-bi2462.234`.
