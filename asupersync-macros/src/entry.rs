//! Implementation of `#[asupersync::main]` and `#[asupersync::test]`.

use proc_macro::TokenStream;
use proc_macro2::{Literal, TokenStream as TokenStream2};
use quote::quote;
use syn::parse::{Parse, ParseStream};
use syn::spanned::Spanned;
use syn::{
    Error, FnArg, GenericArgument, Ident, ItemFn, LitBool, LitInt, LitStr, Pat, PathArguments,
    Result, ReturnType, Token, Type, parse_macro_input,
};

/// Upper bound of the lazily populated blocking pool that the entry macros
/// configure by default. It mirrors tokio's `max_blocking_threads` default so
/// `spawn_blocking` from an entry-macro program offloads to a dedicated thread
/// instead of running inline on an async worker. Threads are only created on
/// demand (`min = 0`) and retire when idle. `blocking = 0` configures no pool,
/// so blocking work runs inline.
///
/// This equals the `RuntimeBuilder::new()` default but is emitted explicitly,
/// so an expansion keeps its pool when paired with an `asupersync` release
/// from before that default, and keeps sizing ATP's CPU fan-out as before.
const DEFAULT_BLOCKING_THREADS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuntimeFlavor {
    CurrentThread,
    MultiThread,
}

impl RuntimeFlavor {
    /// `#[main]` drives a production program, so it defaults to the
    /// multi-thread scheduler with the host-independent worker count
    /// (`RuntimeBuilder::multi_thread()`). `#[test]` keeps the current-thread
    /// default so test bodies stay replay-stable under the Rust test harness.
    const fn default_for(kind: EntryKind) -> Self {
        match kind {
            EntryKind::Main => Self::MultiThread,
            EntryKind::Test => Self::CurrentThread,
        }
    }
}

/// Default bound, in milliseconds, for draining the root region after the
/// entry future returns. Tasks that outlive `main` are protocol-cancelled and
/// given this long to run their cleanup before teardown drops the rest.
const DEFAULT_DRAIN_MS: u64 = 2_000;

#[derive(Debug, Default)]
struct EntryArgs {
    flavor: Option<RuntimeFlavor>,
    workers: Option<usize>,
    poll_budget: Option<u32>,
    blocking: Option<usize>,
    drain_ms: Option<u64>,
    drain_report: bool,
    drain_timeout_exit_code: Option<u8>,
}

impl Parse for EntryArgs {
    fn parse(input: ParseStream<'_>) -> Result<Self> {
        let mut args = Self::default();

        while !input.is_empty() {
            let key: Ident = input.parse()?;
            match key.to_string().as_str() {
                "flavor" => {
                    input.parse::<Token![=]>()?;
                    args.flavor = Some(parse_flavor(input)?);
                }
                "blocking" => {
                    input.parse::<Token![=]>()?;
                    let value: LitInt = input.parse()?;
                    args.blocking = Some(value.base10_parse::<usize>()?);
                }
                "drain_ms" => {
                    input.parse::<Token![=]>()?;
                    let value: LitInt = input.parse()?;
                    args.drain_ms = Some(value.base10_parse::<u64>()?);
                }
                "drain_report" => {
                    input.parse::<Token![=]>()?;
                    args.drain_report = input.parse::<LitBool>()?.value;
                }
                "drain_timeout_exit_code" => {
                    input.parse::<Token![=]>()?;
                    let value: LitInt = input.parse()?;
                    let code = value.base10_parse::<u8>()?;
                    if code == 0 {
                        return Err(Error::new(
                            value.span(),
                            "drain_timeout_exit_code must be between 1 and 255",
                        ));
                    }
                    args.drain_timeout_exit_code = Some(code);
                }
                "workers" => {
                    input.parse::<Token![=]>()?;
                    let value: LitInt = input.parse()?;
                    let workers = value.base10_parse::<usize>()?;
                    if workers == 0 {
                        return Err(Error::new(value.span(), "workers must be at least 1"));
                    }
                    args.workers = Some(workers);
                }
                "budget" => {
                    input.parse::<Token![=]>()?;
                    let value: LitInt = input.parse()?;
                    let poll_budget = value.base10_parse::<u32>()?;
                    if poll_budget == 0 {
                        return Err(Error::new(value.span(), "budget must be at least 1"));
                    }
                    args.poll_budget = Some(poll_budget);
                }
                _ => {
                    return Err(unsupported_entry_arg(&key));
                }
            }

            if input.peek(Token![,]) {
                input.parse::<Token![,]>()?;
            } else if !input.is_empty() {
                return Err(input.error("expected `,` between asupersync entry arguments"));
            }
        }

        Ok(args)
    }
}

pub fn main_impl(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args = parse_macro_input!(attr as EntryArgs);
    let input = parse_macro_input!(item as ItemFn);
    expand_entry(&args, input, EntryKind::Main)
        .unwrap_or_else(Error::into_compile_error)
        .into()
}

pub fn test_impl(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args = parse_macro_input!(attr as EntryArgs);
    let input = parse_macro_input!(item as ItemFn);
    expand_entry(&args, input, EntryKind::Test)
        .unwrap_or_else(Error::into_compile_error)
        .into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    Main,
    Test,
}

fn validate_drain_timeout_exit_code(args: &EntryArgs, name: &Ident, kind: EntryKind) -> Result<()> {
    if args.drain_timeout_exit_code.is_none() {
        return Ok(());
    }
    let problem = match kind {
        EntryKind::Test => {
            "`drain_timeout_exit_code` is only for `#[asupersync::main]`: \
             it would end the process of the other tests"
        }
        EntryKind::Main if args.drain_ms == Some(0) => {
            "`drain_timeout_exit_code` needs a drain, and `drain_ms = 0` skips it"
        }
        EntryKind::Main => return Ok(()),
    };
    Err(Error::new(name.span(), problem))
}

/// The match arm for a drain that did not panic. With an exit code, the drain
/// step says whether it timed out.
fn drained_arm_tokens(args: &EntryArgs, returns: &ReturnType) -> TokenStream2 {
    let Some(code) = args.drain_timeout_exit_code else {
        return quote!(::core::result::Result::Ok(()) => output,);
    };
    let literal = Literal::i32_unsuffixed(i32::from(code));
    // An `Err` of the entry function is reported and exits non-zero anyway.
    let condition = match returns {
        ReturnType::Default => quote!(__asupersync_entry_timed_out),
        ReturnType::Type(..) => quote!(__asupersync_entry_timed_out && output.is_ok()),
    };
    quote! {
        ::core::result::Result::Ok(__asupersync_entry_timed_out) => {
            if #condition {
                // `exit` runs no destructor: tear down first, as a return does.
                ::core::mem::drop(__asupersync_entry_runtime);
                ::std::process::exit(#literal);
            }
            output
        }
    }
}

fn expand_entry(args: &EntryArgs, mut function: ItemFn, kind: EntryKind) -> Result<TokenStream2> {
    validate_entry_signature(&function, kind)?;
    validate_drain_timeout_exit_code(args, &function.sig.ident, kind)?;
    let cx_ident = take_optional_cx_arg(&mut function)?;

    // syn 3.0 added the non-exhaustive `modifiers` field. Entry functions are
    // free functions, so there is no modifier to carry into the expansion.
    let ItemFn {
        attrs,
        vis,
        mut sig,
        block,
        ..
    } = function;
    sig.asyncness = None;

    let builder = builder_tokens(args, kind);
    let cx_binding = cx_ident.map(|ident| {
        quote! {
            let __asupersync_entry_cx =
                ::asupersync::Cx::current().expect("asupersync entry macro installed a root Cx");
            let #ident = &__asupersync_entry_cx;
        }
    });
    // In a file with `use asupersync::test;` a plain `#[test]` would be this macro again.
    let test_attr = (kind == EntryKind::Test).then(|| quote!(#[::core::prelude::v1::test]));
    // Root-region drain: tasks that outlive the entry future are
    // protocol-cancelled and given `drain_ms` to finish cleanup before
    // teardown. `drain_ms = 0` restores drop-at-teardown.
    // Published 0.4.x runtimes accept newer macro versions. For an omitted
    // bound, let runtimes without the drain API retain their old teardown;
    // an inherent method takes precedence when the runtime provides it.
    // Explicit positive bounds and an exit code for a timeout must require that
    // API instead of falling back.
    let api_required = args.drain_ms.is_some() || args.drain_timeout_exit_code.is_some();
    let legacy_drain_fallback = (!api_required).then(|| {
        quote! {
            trait __AsupersyncEntryDrainFallback {
                fn drain_root_region(&self, _bound: ::core::time::Duration) {}
            }
            impl __AsupersyncEntryDrainFallback for ::asupersync::runtime::Runtime {}
            // Keep the fallback used without overriding the caller's lint policy
            // or invoking it when an inherent drain method is available.
            let _ = <::asupersync::runtime::Runtime as
                __AsupersyncEntryDrainFallback>::drain_root_region;
        }
    });
    let drain_step = match args.drain_ms.unwrap_or(DEFAULT_DRAIN_MS) {
        0 => None,
        millis => {
            let literal = Literal::u64_unsuffixed(millis);
            let report = args.drain_report.then(|| quote! {
                let _ = ::std::io::Write::write_fmt(
                    &mut ::std::io::stderr(),
                    ::core::format_args!("asupersync root drain: {:?}\n", __asupersync_entry_drain),
                );
            });
            let timed_out = args.drain_timeout_exit_code.map(|_| {
                quote! {
                    __asupersync_entry_drain
                        == ::asupersync::runtime::RootDrainOutcome::TimedOut
                }
            });
            Some(quote! {
                {
                    #legacy_drain_fallback
                    let __asupersync_entry_drain = __asupersync_entry_runtime
                        .drain_root_region(::core::time::Duration::from_millis(#literal));
                    #report
                    #timed_out
                }
            })
        }
    };
    let drained_arm = drained_arm_tokens(args, &sig.output);

    Ok(quote! {
        #(#attrs)*
        #test_attr
        #vis #sig {
            let __asupersync_entry_runtime = #builder
                .build()
                .expect("asupersync entry macro failed to build the runtime");
            // Keep the runtime alive while unwinding the entry future so
            // root-owned children and finalizers still receive their drain.
            // The closure returns the entry's output in a one-element tuple:
            // a closure returning a `Result` with a large error type, such as
            // `asupersync::Error`, trips `clippy::result_large_err` at the
            // attribute, in the caller's crate.
            let __asupersync_entry_output = ::std::panic::catch_unwind(
                ::std::panic::AssertUnwindSafe(|| {
                    (__asupersync_entry_runtime.block_on(async move {
                        #cx_binding
                        #block
                    }),)
                }),
            );
            let __asupersync_drain_output = ::std::panic::catch_unwind(
                ::std::panic::AssertUnwindSafe(|| { #drain_step }),
            );
            match __asupersync_entry_output {
                ::core::result::Result::Ok((output,)) => match __asupersync_drain_output {
                    #drained_arm
                    ::core::result::Result::Err(panic) => ::std::panic::resume_unwind(panic),
                },
                ::core::result::Result::Err(panic) => {
                    if let ::core::result::Result::Err(secondary) = __asupersync_drain_output {
                        // A secondary panic payload may panic on Drop.
                        // Preserve the original entry failure even then.
                        ::core::mem::forget(secondary);
                    }
                    ::std::panic::resume_unwind(panic)
                },
            }
        }
    })
}

fn validate_entry_signature(function: &ItemFn, kind: EntryKind) -> Result<()> {
    let sig = &function.sig;
    if sig.asyncness.is_none() {
        return Err(Error::new(
            sig.fn_token.span(),
            "asupersync entry macros require an async function",
        ));
    }
    if sig.constness.is_some() {
        return Err(Error::new(
            sig.constness.span(),
            "asupersync entry macros do not support const functions",
        ));
    }
    // syn 3.0 replaced `unsafety: Option<Token![unsafe]>` with the `Safety`
    // enum, which also distinguishes an explicit `safe` marker from the
    // default. Only the `unsafe` case is rejected here.
    if let syn::Safety::Unsafe(unsafe_token) = &sig.safety {
        return Err(Error::new(
            unsafe_token.span(),
            "asupersync entry macros do not support unsafe entry functions",
        ));
    }
    if sig.abi.is_some() {
        return Err(Error::new(
            sig.abi.span(),
            "asupersync entry macros do not support extern entry functions",
        ));
    }
    if !sig.generics.params.is_empty() {
        return Err(Error::new(
            sig.generics.span(),
            "asupersync entry macros do not support generic entry functions",
        ));
    }
    validate_return_type(&sig.output)?;

    match kind {
        EntryKind::Main if sig.ident != "main" => Err(Error::new(
            sig.ident.span(),
            "#[asupersync::main] must be applied to `async fn main`",
        )),
        _ => Ok(()),
    }
}

fn validate_return_type(output: &ReturnType) -> Result<()> {
    match output {
        ReturnType::Default => Ok(()),
        ReturnType::Type(_, ty) if is_unit_result(ty) => Ok(()),
        ReturnType::Type(_, ty) => Err(Error::new(
            ty.span(),
            "asupersync entry macros support only `()` or `Result<(), E>` return types",
        )),
    }
}

fn is_unit_result(ty: &Type) -> bool {
    let Type::Path(path) = ty else {
        return false;
    };
    let Some(segment) = path.path.segments.last() else {
        return false;
    };
    if segment.ident != "Result" {
        return false;
    }
    let PathArguments::AngleBracketed(args) = &segment.arguments else {
        return false;
    };
    let Some(GenericArgument::Type(Type::Tuple(ok_type))) = args.args.first() else {
        return false;
    };
    ok_type.elems.is_empty()
}

fn take_optional_cx_arg(function: &mut ItemFn) -> Result<Option<Ident>> {
    match function.sig.inputs.len() {
        0 => Ok(None),
        1 => {
            let Some(arg) = function.sig.inputs.first() else {
                return Ok(None);
            };
            let FnArg::Typed(pat_type) = arg else {
                return Err(Error::new(
                    arg.span(),
                    "asupersync entry macros support at most one `cx: &Cx` argument",
                ));
            };
            let Pat::Ident(pat_ident) = pat_type.pat.as_ref() else {
                return Err(Error::new(
                    pat_type.pat.span(),
                    "asupersync entry macro Cx argument must use an identifier pattern",
                ));
            };
            if pat_ident.by_ref.is_some() || pat_ident.mutability.is_some() {
                return Err(Error::new(
                    pat_ident.span(),
                    "asupersync entry macro Cx argument must be written as `cx: &Cx`",
                ));
            }
            if !is_cx_reference(&pat_type.ty) {
                return Err(Error::new(
                    pat_type.ty.span(),
                    "asupersync entry macro argument must be `&Cx`",
                ));
            }
            let ident = pat_ident.ident.clone();
            function.sig.inputs.clear();
            Ok(Some(ident))
        }
        _ => Err(Error::new(
            function.sig.inputs.span(),
            "asupersync entry macros support only `()` or `(cx: &Cx)` parameters",
        )),
    }
}

fn is_cx_reference(ty: &Type) -> bool {
    let Type::Reference(reference) = ty else {
        return false;
    };
    if reference.mutability.is_some() {
        return false;
    }
    let Type::Path(path) = reference.elem.as_ref() else {
        return false;
    };
    path.path.segments.last().is_some_and(|segment| {
        segment.ident == "Cx" && matches!(segment.arguments, PathArguments::None)
    })
}

fn builder_tokens(args: &EntryArgs, kind: EntryKind) -> TokenStream2 {
    let base = match args
        .flavor
        .unwrap_or_else(|| RuntimeFlavor::default_for(kind))
    {
        RuntimeFlavor::CurrentThread => {
            quote!(::asupersync::runtime::RuntimeBuilder::current_thread())
        }
        RuntimeFlavor::MultiThread => quote!(::asupersync::runtime::RuntimeBuilder::multi_thread()),
    };
    let worker_step = args.workers.map(|workers| {
        let literal = Literal::usize_unsuffixed(workers);
        quote!(.worker_threads(#literal))
    });
    let budget_step = args.poll_budget.map(|budget| {
        let literal = Literal::u32_unsuffixed(budget);
        quote!(.poll_budget(#literal))
    });
    // Entry-macro programs get an on-demand pool unless the author opts out
    // with `blocking = 0`. The opt-out is emitted too: omitting it would
    // inherit the builder's default pool (kpmoy5.1.15).
    let max_threads = args.blocking.unwrap_or(DEFAULT_BLOCKING_THREADS);
    let literal = Literal::usize_unsuffixed(max_threads);
    let blocking_step = quote!(.blocking_threads(0, #literal));

    quote!(#base #worker_step #budget_step #blocking_step)
}

fn unsupported_entry_arg(key: &Ident) -> Error {
    let key_name = key.to_string();
    let suggestion = match key_name.as_str() {
        "flavour" | "runtime" => Some("flavor"),
        "worker" | "worker_threads" => Some("workers"),
        "poll_budget" | "task_budget" => Some("budget"),
        "blocking_threads" | "max_blocking" | "blocking_pool" => Some("blocking"),
        "drain" | "drain_timeout" | "drain_millis" | "shutdown_ms" => Some("drain_ms"),
        "exit_code" | "drain_exit_code" => Some("drain_timeout_exit_code"),
        _ => None,
    };
    let mut message = format!(
        "unsupported asupersync entry argument `{key_name}`; valid arguments are `flavor`, `workers`, `budget`, `blocking`, `drain_ms`, `drain_report`, and `drain_timeout_exit_code`"
    );
    if let Some(suggestion) = suggestion {
        message.push_str("; did you mean `");
        message.push_str(suggestion);
        message.push_str("`?");
    }
    Error::new(key.span(), message)
}

fn parse_flavor(input: ParseStream<'_>) -> Result<RuntimeFlavor> {
    let (value, span) = if input.peek(LitStr) {
        let lit: LitStr = input.parse()?;
        (lit.value(), lit.span())
    } else {
        let ident: Ident = input.parse()?;
        (ident.to_string(), ident.span())
    };

    match value.as_str() {
        "current_thread" => Ok(RuntimeFlavor::CurrentThread),
        "multi_thread" => Ok(RuntimeFlavor::MultiThread),
        _ => Err(Error::new(
            span,
            "flavor must be `current_thread` or `multi_thread`",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quote::quote;

    #[test]
    fn main_expansion_builds_multi_thread_runtime_with_blocking_pool_by_default() {
        let input: ItemFn = syn::parse2(quote! {
            async fn main() {}
        })
        .unwrap();
        let tokens = expand_entry(&EntryArgs::default(), input, EntryKind::Main)
            .unwrap()
            .to_string();
        assert!(tokens.contains("RuntimeBuilder :: multi_thread"));
        assert!(!tokens.contains("RuntimeBuilder :: current_thread"));
        assert!(tokens.contains("blocking_threads (0 , 512)"));
        assert!(tokens.contains("block_on"));
    }

    #[test]
    fn test_expansion_builds_current_thread_runtime_with_blocking_pool_by_default() {
        let input: ItemFn = syn::parse2(quote! {
            async fn works() {}
        })
        .unwrap();
        let tokens = expand_entry(&EntryArgs::default(), input, EntryKind::Test)
            .unwrap()
            .to_string();
        assert!(tokens.contains("RuntimeBuilder :: current_thread"));
        assert!(tokens.contains("blocking_threads (0 , 512)"));
    }

    #[test]
    fn explicit_flavor_overrides_the_kind_default() {
        let input: ItemFn = syn::parse2(quote! {
            async fn main() {}
        })
        .unwrap();
        let args = EntryArgs {
            flavor: Some(RuntimeFlavor::CurrentThread),
            ..EntryArgs::default()
        };
        let tokens = expand_entry(&args, input, EntryKind::Main)
            .unwrap()
            .to_string();
        assert!(tokens.contains("RuntimeBuilder :: current_thread"));
    }

    #[test]
    fn blocking_zero_emits_the_explicit_opt_out() {
        let input: ItemFn = syn::parse2(quote! {
            async fn main() {}
        })
        .unwrap();
        let args = EntryArgs {
            blocking: Some(0),
            ..EntryArgs::default()
        };
        let tokens = expand_entry(&args, input, EntryKind::Main)
            .unwrap()
            .to_string();
        assert!(
            tokens.contains("blocking_threads (0 , 0)"),
            "an omitted step would inherit the builder's default pool: {tokens}"
        );
    }

    #[test]
    fn parses_blocking_argument_and_suggests_it_for_near_misses() {
        let args: EntryArgs = syn::parse2(quote!(blocking = 8, workers = 2)).unwrap();
        assert_eq!(args.blocking, Some(8));
        assert_eq!(args.workers, Some(2));
        assert_eq!(args.flavor, None);

        let err = syn::parse2::<EntryArgs>(quote!(blocking_threads = 4)).unwrap_err();
        let message = err.to_string();
        assert!(message.contains(
            "valid arguments are `flavor`, `workers`, `budget`, `blocking`, `drain_ms`, `drain_report`, and `drain_timeout_exit_code`"
        ));
        assert!(message.contains("did you mean `blocking`"));
    }

    #[test]
    fn main_expansion_drains_the_root_region_by_default_and_drain_zero_skips_it() {
        let input: ItemFn = syn::parse2(quote! {
            async fn main() {}
        })
        .unwrap();
        let tokens = expand_entry(&EntryArgs::default(), input.clone(), EntryKind::Main)
            .unwrap()
            .to_string();
        assert!(tokens.contains("drain_root_region"));
        assert!(tokens.contains("from_millis (2000)"));
        assert!(tokens.contains("__AsupersyncEntryDrainFallback"));

        let args = EntryArgs {
            drain_ms: Some(0),
            ..EntryArgs::default()
        };
        let tokens = expand_entry(&args, input, EntryKind::Main)
            .unwrap()
            .to_string();
        assert!(!tokens.contains("drain_root_region"));
    }

    #[test]
    fn explicit_positive_drain_requires_the_runtime_api_without_a_fallback() {
        let input: ItemFn = syn::parse2(quote! {
            async fn main() {}
        })
        .unwrap();
        let args = EntryArgs {
            drain_ms: Some(7),
            ..EntryArgs::default()
        };
        let tokens = expand_entry(&args, input, EntryKind::Main)
            .unwrap()
            .to_string();
        assert!(tokens.contains("drain_root_region"));
        assert!(tokens.contains("from_millis (7)"));
        assert!(!tokens.contains("__AsupersyncEntryDrainFallback"));
    }

    #[test]
    fn entry_drain_report_is_opt_in_and_panic_is_resumed_after_drain() {
        let input: ItemFn = syn::parse2(quote! { async fn main() {} }).unwrap();
        let default = expand_entry(&EntryArgs::default(), input.clone(), EntryKind::Main)
            .unwrap()
            .to_string();
        assert!(!default.contains("asupersync root drain:"));
        assert!(!default.contains("write_fmt"));
        let args: EntryArgs = syn::parse2(quote!(drain_report = true)).unwrap();
        let reported = expand_entry(&args, input.clone(), EntryKind::Main)
            .unwrap()
            .to_string();
        assert!(reported.contains("asupersync root drain:"));
        let catch = reported.find("catch_unwind").unwrap();
        let drain = reported.rfind(". drain_root_region").unwrap();
        let resume = reported.find("resume_unwind").unwrap();
        assert!(catch < drain && drain < resume);
        assert!(
            !syn::parse2::<EntryArgs>(quote!(drain_report = false))
                .unwrap()
                .drain_report
        );
        assert!(syn::parse2::<EntryArgs>(quote!(drain_report = "true")).is_err());
        let skipped: EntryArgs = syn::parse2(quote!(drain_report = true, drain_ms = 0)).unwrap();
        let skipped = expand_entry(&skipped, input, EntryKind::Main)
            .unwrap()
            .to_string();
        assert!(!skipped.contains("asupersync root drain:"));
    }

    #[test]
    fn a_timed_out_drain_sets_the_exit_code_of_main_only_on_request() {
        let main: ItemFn = syn::parse2(quote! { async fn main() {} }).unwrap();
        let default = expand_entry(&EntryArgs::default(), main.clone(), EntryKind::Main)
            .unwrap()
            .to_string();
        assert!(!default.contains("process :: exit"));

        let args: EntryArgs = syn::parse2(quote!(drain_timeout_exit_code = 75)).unwrap();
        let requested = expand_entry(&args, main.clone(), EntryKind::Main)
            .unwrap()
            .to_string();
        assert!(requested.contains("process :: exit (75)"));
        assert!(
            !requested.contains("__AsupersyncEntryDrainFallback"),
            "a runtime without the drain API cannot honor the request"
        );
        assert!(!requested.contains("is_ok"));
        let fallible: ItemFn =
            syn::parse2(quote! { async fn main() -> Result<(), String> { Ok(()) } }).unwrap();
        let fallible = expand_entry(&args, fallible, EntryKind::Main)
            .unwrap()
            .to_string();
        assert!(fallible.contains("output . is_ok ()"));

        for code in [quote!(0), quote!(256), quote!("75")] {
            let args = syn::parse2::<EntryArgs>(quote!(drain_timeout_exit_code = #code));
            assert!(args.is_err(), "{code}");
        }
        let near_miss = syn::parse2::<EntryArgs>(quote!(exit_code = 75)).unwrap_err();
        assert!(
            near_miss
                .to_string()
                .contains("did you mean `drain_timeout_exit_code`?")
        );
        let skipped: EntryArgs =
            syn::parse2(quote!(drain_ms = 0, drain_timeout_exit_code = 75)).unwrap();
        let skipped = expand_entry(&skipped, main, EntryKind::Main).unwrap_err();
        assert!(skipped.to_string().contains("needs a drain"));
        let test: ItemFn = syn::parse2(quote! { async fn works() {} }).unwrap();
        let test = expand_entry(&args, test, EntryKind::Test).unwrap_err();
        assert!(test.to_string().contains("only for `#[asupersync::main]`"));
    }

    #[test]
    fn test_expansion_installs_test_attribute_and_cx_binding() {
        let input: ItemFn = syn::parse2(quote! {
            async fn works(cx: &asupersync::Cx) {
                let _ = cx.task_id();
            }
        })
        .unwrap();
        let tokens = expand_entry(&EntryArgs::default(), input, EntryKind::Test)
            .unwrap()
            .to_string();
        assert!(tokens.contains("# [:: core :: prelude :: v1 :: test]"));
        assert!(tokens.contains("Cx :: current"));
        assert!(!tokens.contains("async fn works"));
    }

    #[test]
    fn rejects_non_async_entry() {
        let input: ItemFn = syn::parse2(quote! {
            fn main() {}
        })
        .unwrap();
        let err = expand_entry(&EntryArgs::default(), input, EntryKind::Main).unwrap_err();
        assert!(
            err.to_string()
                .contains("entry macros require an async function")
        );
    }

    #[test]
    fn rejects_non_unit_non_result_return_type() {
        let input: ItemFn = syn::parse2(quote! {
            async fn main() -> u8 {
                1
            }
        })
        .unwrap();
        let err = expand_entry(&EntryArgs::default(), input, EntryKind::Main).unwrap_err();
        assert!(
            err.to_string()
                .contains("support only `()` or `Result<(), E>` return types")
        );
    }
}
