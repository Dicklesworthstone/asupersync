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
| **Relay and mailbox** | |
| A recipient that is offline fetches the file later; acceptance by the relay is not reported as delivery | `acceptance_1_…` |
| Wrong recipients, exceeded quotas and unsupported modes are refused; a transfer can be cancelled until it is committed | `acceptance_1_…` |
| Relay and receiver are killed with SIGKILL and resume; expired transfers are removed | `acceptance_3_…` |
| A send or receive that was killed continues with the same command, and nothing is delivered twice | `a_killed_send_continues`, `an_accepted_mail_is_neither_sent_twice_nor_lost`, `a_recv_killed_at_the_acknowledgement_ends_well` |
| A received file replaces another one only with `--overwrite`, and its name cannot lead out of the directory | `a_received_file_replaces_no_other`, `names_that_could_do_harm_are_refused` |
| The relay cannot lie about who sent a file | `a_relay_cannot_lie_about_the_sender` |
| A transfer id from the network cannot name a path; malformed ids are refused | `hostile_transfer_ids_are_refused_and_delete_nothing` |
| The relay's store and its connections contain no 16 bytes of the content, not the file name and not the digest, neither as they are nor as hex | `intermediary_neither_stores_nor_sees_content_name_or_digest` |
| The byte limit holds for the disk, and one sender cannot use it up | `the_byte_limit_holds_for_the_data_directory`, `one_sender_cannot_use_up_the_relay` |
| **Several donors** | |
| 5 MiB from three donors, with commands alone | `a_large_file_comes_from_three_donors_by_commands_alone` |
| Donors that lie, stall, refuse or are killed do not stop a transfer, and the receipt names them | `bad_donors_do_not_stop_a_transfer_and_are_named`, `a_donor_killed_in_the_middle_does_not_stop_a_transfer` |
| Donors that have only a part each are enough | `donors_with_a_part_each_are_enough` |
| Corrupt, duplicate and late donors: one verified result, or an error after a bounded number of attempts | `acceptance_2_…` |
| **Both** | |
| No secret is a command line argument; weak and readable secrets are refused | `no_secret_is_on_a_command_line`, `weak_or_public_secrets_are_refused` |
| No service listens outside loopback addresses | `services_refuse_to_listen_outside_loopback` |

The test for the relay's store also sends the same file through a client that does not seal it, and
must then find all three. The search compares bytes. It says nothing about what sizes and times
reveal, or about the strength of the encryption. All kills are SIGKILL; no test cuts the power. All
processes run on one machine, so nothing here shows how ATP behaves on a real network.

## What the model does not show

`tests/atp_mailbox_swarm_e2e.rs` was written before the product had a relay. Its relay is a `HashMap`
that stores the bytes it is given, and nothing in it calls ATP. A green run says nothing about ATP,
although it prints "Relay never accesses plaintext" and similar lines. These behaviours appear only
there, so they are **not proven** for the product:

- rarest-first piece selection and trust scores
- eviction from a cache
- donors that join during a transfer
- capability-scoped seeding and its revocation
- redaction in logs

`scripts/ci/generate_matrix.py` lists what the other ATP lanes prove and do not prove. Open work is in
`asupersync-bi2462.234`.
