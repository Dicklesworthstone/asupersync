# ASUP-E701 - ATP Command Not Implemented

## Symptom

`[ASUP-E701]` appears when a program calls an operation of the ATP SDK that has
no implementation. The operation fails closed instead of simulating success or
reporting a retryable service outage.

No command of `asupersync atp` reports it any more. Up to 0.7.0 these did:
`sync`, `mirror`, `watch`, `get`, `share`, `pair`, `seed`, `inbox`, `resume`,
`cancel`, `transfer-status`, `bench` and `send --explain`.

## Probable Causes

- The program sends, receives, resumes or cancels an object through `AtpSdk`, or
  asks a session for an `AtpWriter` or `AtpReader`. These operations have no
  implementation, neither in-process nor through a daemon.
- The program opens or closes a session, or verifies an object, through a
  daemon. In-process, opening and verifying work.
- The command comes from version 0.7.0 or older.

## Fix

- In a program, use the native transfers of the SDK, which need the feature
  `tls`: `AtpSdk::native_transfers` for files and directories,
  `AtpSdk::live_stream_sender` and `AtpSdk::live_stream_receiver` for streams.
- On the command line, use a version after 0.7.0, or the `send`, `recv` and
  `serve` commands of the standalone `atp` binary.
- Do not retry. The same call gives the same answer until the operation is
  implemented.

## Example

`AtpSession::create_writer` returns `ProtocolError::NotImplemented`. Its text
starts with `[ASUP-E701] ATP command is not yet implemented`.

## Related

- `ASUP-E702`
