//! Every loop that asks `Waker::will_wake` was read, and is listed here.
//!
//! `will_wake` is best effort: a clone may compare unequal to its own original
//! every time. A loop may use the answer to save a clone, but it must not wait
//! for the answer to become true. One that did kept a worker at 100 % CPU
//! (asupersync-bi2462.203).
//!
//! When `every_loop_around_will_wake_is_reviewed` fails for a new loop, read it.
//! Once it holds one prepared clone it has to store that clone and leave, or it
//! has to walk a bounded list. Then add it to `REVIEWED`.
//!
//! No-claim: loops that reach `will_wake` through a helper function are not
//! found. They were read once, on 2026-12-22, and none waits for the answer.

use std::collections::BTreeMap;
use std::path::Path;

/// File, function, and number of `will_wake` calls inside a loop of it.
const REVIEWED: &[(&str, &str, usize)] = &[
    ("src/channel/broadcast.rs", "poll_recv_with_waiter", 1),
    ("src/channel/mpsc.rs", "poll_inner", 1),
    ("src/channel/mpsc.rs", "poll_recv", 1),
    ("src/channel/mpsc.rs", "poll_recv_many", 1),
    ("src/channel/oneshot.rs", "poll_closed", 2),
    ("src/channel/watch.rs", "refresh_waker", 1),
    ("src/channel/watch.rs", "register_waker", 1),
    ("src/grpc/client.rs", "poll", 1),
    ("src/io/duplex.rs", "poll_pipe", 1),
    ("src/io/stdio.rs", "poll", 1),
    ("src/net/tcp/virtual_tcp.rs", "lock_ready_half", 1),
    ("src/net/websocket/split.rs", "poll", 1),
    ("src/runtime/spawn_blocking.rs", "poll", 1),
    ("src/service/rate_limit.rs", "poll_ready_with_time", 1),
    ("src/sync/barrier.rs", "poll", 1),
    ("src/sync/semaphore.rs", "poll", 1),
    ("src/sync/semaphore.rs", "poll_with_registration", 1),
    ("src/web/router.rs", "poll_outcome", 1),
];

/// Replaces comments, strings and character literals by spaces.
fn mask(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut code = String::with_capacity(source.len());
    let mut at = 0;
    while at < chars.len() {
        let rest = &chars[at..];
        let length = literal_or_comment(rest, at.checked_sub(1).map(|before| chars[before]));
        if length == 0 {
            code.push(rest[0]);
            at += 1;
        } else {
            code.push(' ');
            at += length;
        }
    }
    code
}

/// Length of the comment, string or character literal that starts here, or 0.
fn literal_or_comment(rest: &[char], before: Option<char>) -> usize {
    let until = |start: usize, end: &str| {
        let end: Vec<char> = end.chars().collect();
        (start..rest.len())
            .find(|&at| rest[at..].starts_with(&end))
            .map_or(rest.len(), |at| at + end.len())
    };
    match rest {
        ['/', '/', ..] => until(2, "\n"),
        ['/', '*', ..] => {
            let (mut depth, mut at) = (1, 2);
            while depth > 0 && at < rest.len() {
                match rest[at..] {
                    ['/', '*', ..] => (depth, at) = (depth + 1, at + 2),
                    ['*', '/', ..] => (depth, at) = (depth - 1, at + 2),
                    _ => at += 1,
                }
            }
            at
        }
        ['r', '"' | '#', ..] if !before.is_some_and(|c| c.is_alphanumeric() && c != 'b') => {
            let hashes = rest[1..].iter().take_while(|&&c| c == '#').count();
            if rest.get(1 + hashes) == Some(&'"') {
                until(2 + hashes, &format!("\"{}", "#".repeat(hashes)))
            } else {
                0
            }
        }
        ['"', ..] => {
            let mut at = 1;
            while at < rest.len() && rest[at] != '"' {
                at += if rest[at] == '\\' { 2 } else { 1 };
            }
            at + 1
        }
        ['\'', '\\', _, ..] => until(3, "'"),
        ['\'', _, '\'', ..] => 3,
        _ => 0,
    }
}

#[derive(Clone, Copy)]
struct LoopHead {
    keyword_end: usize,
    needs: Option<&'static str>,
    nesting: usize,
}

enum Block {
    Function(String),
    Loop,
    /// Braces of a pattern inside the head of a `while let` or `for`.
    Pattern(LoopHead),
    Other,
}

/// Functions with `will_wake` inside one of their own loops, with the count.
fn will_wake_in_loops(source: &str) -> BTreeMap<String, usize> {
    let code = mask(source);
    let mut found = BTreeMap::new();
    let mut blocks: Vec<Block> = Vec::new();
    let mut function = None;
    let mut head: Option<LoopHead> = None;
    let mut nesting = 0_usize;
    let mut after_fn = false;
    let mut word_start = None;
    for (at, ch) in code.char_indices().chain([(code.len(), ' ')]) {
        if ch.is_alphanumeric() || ch == '_' {
            word_start.get_or_insert(at);
            continue;
        }
        if let Some(start) = word_start.take() {
            let word = &code[start..at];
            let needs = match word {
                "while" if code[at..].trim_start().starts_with("let ") => Some("="),
                "for" => Some(" in "),
                _ => None,
            };
            if after_fn {
                function = Some(word.to_owned());
            } else if matches!(word, "loop" | "while" | "for") && ch != '<' {
                // `for<'a>` in a bound is no loop.
                head = Some(LoopHead {
                    keyword_end: at,
                    needs,
                    nesting,
                });
            } else if word == "will_wake" {
                let own = blocks
                    .iter()
                    .rposition(|block| matches!(block, Block::Function(_)));
                if let Some(own) = own
                    && let Block::Function(name) = &blocks[own]
                    && blocks[own..].iter().any(|b| matches!(b, Block::Loop))
                {
                    *found.entry(name.clone()).or_insert(0) += 1;
                }
            }
            after_fn = word == "fn";
        }
        match ch {
            '(' | '[' => {
                nesting += 1;
                after_fn = false;
            }
            ')' | ']' => nesting = nesting.saturating_sub(1),
            ';' => {
                // `[u8; 4]` in a signature does not end it.
                if head.is_some_and(|head| head.nesting >= nesting) {
                    head = None;
                }
                if nesting == 0 {
                    function = None;
                }
            }
            '{' => {
                let block = match head {
                    Some(open) if open.nesting == nesting => {
                        head = None;
                        let text = &code[open.keyword_end..at];
                        if open.needs.is_none_or(|needs| text.contains(needs)) {
                            Block::Loop
                        } else {
                            // Also the body of `impl Trait for Type`. Nothing
                            // that continues a loop head follows its end.
                            Block::Pattern(open)
                        }
                    }
                    _ => function.take().map_or(Block::Other, Block::Function),
                };
                blocks.push(block);
            }
            '}' => {
                if let Some(Block::Pattern(open)) = blocks.pop() {
                    let next = code[at + 1..].trim_start();
                    if ["in ", "=", ",", ")", "|", "]"]
                        .iter()
                        .any(|follows| next.starts_with(follows))
                    {
                        head = Some(open);
                    }
                }
            }
            _ => {}
        }
    }
    found
}

fn scan(dir: &Path, root: &Path, found: &mut BTreeMap<(String, String), usize>) {
    for entry in std::fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("directory entry").path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if name != "tests" {
                scan(&path, root, found);
            }
        } else if path.extension().is_some_and(|it| it == "rs") && !name.ends_with("tests.rs") {
            let source = std::fs::read_to_string(&path).expect("UTF-8 source");
            if source.contains("will_wake") {
                let file = path.strip_prefix(root).unwrap().to_string_lossy();
                let file = file.replace('\\', "/");
                for (function, calls) in will_wake_in_loops(&source) {
                    found.insert((file.clone(), function), calls);
                }
            }
        }
    }
}

#[test]
fn every_loop_around_will_wake_is_reviewed() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = BTreeMap::new();
    scan(&root.join("src"), root, &mut found);
    let reviewed: BTreeMap<_, _> = REVIEWED
        .iter()
        .map(|&(file, function, calls)| ((file.to_owned(), function.to_owned()), calls))
        .collect();
    assert_eq!(found.len(), REVIEWED.len(), "found: {found:#?}");
    assert_eq!(found, reviewed, "read the loop, then update REVIEWED");
}

#[test]
fn the_scanner_finds_loops_and_only_loops() {
    let source = r##"
        fn waits(slot: &Waker, task: &Waker) {
            loop { if slot.will_wake(task) { return; } }
        }
        fn pattern_head(list: Vec<Pair>) {
            for Pair { left, right } in list { left.will_wake(&right); }
            while let Some(Pair { left, right }) = list.pop() { left.will_wake(&right); }
            while let Pair { left, right } = next() { left.will_wake(&right); }
        }
        fn condition(slot: &Waker, task: &Waker, bytes: [u8; 4]) {
            while !done(|| { true }) { slot.will_wake(task); }
        }
        impl<'a> Wake for Relay<'a> {
            fn no_loop(&self, task: &Waker) -> bool {
                for _ in 0..3 { step('{', '\'', "loop {", r#"while " {"#); }
                /* loop { */ self.0.will_wake(task) // for x in y {
            }
            fn after_a_loop_in_a_closure(&self, task: &Waker) {
                let run = || loop { break; };
                self.0.will_wake(task);
            }
        }
        fn outer() { loop { fn inner(a: &Waker, b: &Waker) { a.will_wake(b); } } }
        fn bound<F>(f: F, a: &Waker, b: &Waker) where F: for<'a> Fn(&'a u8) {
            loop { a.will_wake(b); }
        }
    "##;
    let found = will_wake_in_loops(source);
    let expected = [
        ("bound", 1),
        ("condition", 1),
        ("pattern_head", 3),
        ("waits", 1),
    ];
    assert_eq!(
        found,
        expected
            .into_iter()
            .map(|(name, calls)| (name.to_owned(), calls))
            .collect()
    );
}
