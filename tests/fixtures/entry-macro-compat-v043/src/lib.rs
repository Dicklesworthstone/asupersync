//! The entry macros of this tree on the oldest runtime whose compatibility is
//! promised, 0.4.3. That runtime has no `Runtime::drain_root_region`.
//!
//! Without arguments the macros keep its teardown:
//!
//! ```
//! #[asupersync_macros::main]
//! async fn main() {}
//! ```
//!
//! What only the drain can do must not compile, instead of being ignored:
//!
//! ```compile_fail,E0599
//! #[asupersync_macros::main(drain_ms = 1)]
//! async fn main() {}
//! ```
//!
//! ```compile_fail,E0599,test_harness
//! #[asupersync_macros::test(drain_ms = 1)]
//! async fn works() {}
//! ```
//!
//! ```compile_fail,E0599
//! #[asupersync_macros::main(drain_timeout_exit_code = 75)]
//! async fn main() {}
//! ```

#![forbid(dead_code)]

/// An entry point of a library, called like any function.
#[asupersync_macros::main]
pub async fn main() {}

#[cfg(test)]
mod tests {
    #[asupersync_macros::test]
    async fn an_unconfigured_test_runs() {
        assert!(asupersync::Cx::current().is_some());
    }

    #[test]
    fn an_unconfigured_main_returns() {
        super::main();
    }
}
