# Asupersync

**Spec-first, cancel-correct, capability-secure async runtime for Rust.**

Asupersync is an async runtime of its own, without tokio underneath. It turns
the lifecycle rules that other runtimes leave to discipline into structure:

- **No orphan tasks.** Every task is owned by a region, and a region closes only
  when all its children have ended.
- **Cancellation is a request.** A cancelled task keeps running until it reaches
  a cancellation point, so it can finish its own async cleanup and return a value.
- **No silent drops.** A channel send can reserve capacity first and commit
  later: a cancelled send never loses or half-sends a message.
- **Deterministic tests.** The lab runtime has virtual time and a seeded
  scheduler. The same seed gives the same schedule.

The runtime enforces these guarantees, not the type system, and they cost time
per task. Cleanup budgets are advisory on the production runtime: code that
never reaches a cancellation point is not stopped.

## Start

```bash
cargo add asupersync
```

```rust
use asupersync::main;

#[main]
async fn main() {
    println!("hello from asupersync");
}
```

The default features build on stable Rust 1.95 or newer. TLS, HTTP/3, databases,
Kafka, metrics and the command-line tools are behind features of their own.

## Read on

- [README](https://github.com/Dicklesworthstone/asupersync#readme): the whole
  picture, with measurements against tokio, limitations and the feature list
- [The on-ramp](https://github.com/Dicklesworthstone/asupersync/blob/main/docs/onramp.md):
  from this program to capabilities, budgets and lab tests in four levels
- [Coming from tokio](https://github.com/Dicklesworthstone/asupersync#coming-from-tokio)
- [API documentation](https://docs.rs/asupersync)
- [Changelog](https://github.com/Dicklesworthstone/asupersync/blob/main/CHANGELOG.md)

License: [MIT with an OpenAI/Anthropic rider](https://github.com/Dicklesworthstone/asupersync/blob/main/LICENSE).
