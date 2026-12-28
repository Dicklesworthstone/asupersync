//! Asks a command about a healthy and about a broken subject.
//!
//! A command that gives both the same answer has examined neither. A row names the two subjects,
//! the exit codes, and the field that has to differ. Both runs have a folder and a home of their
//! own and share everything except the planted defect (asupersync-bi2462.262).

use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::File;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// More than any command needs, also on a worker that is busy with other builds.
const PATIENT: Duration = Duration::from_secs(120);
/// So many bytes of each output go into a row.
const SHOWN: usize = 1500;

/// A program with the options that make it print JSON, if it can.
#[derive(Clone, Copy)]
pub struct Program {
    pub name: &'static str,
    pub path: &'static str,
    pub options: &'static [&'static str],
}

/// One command and its two subjects.
#[derive(Clone, Copy)]
pub struct Row {
    /// The subcommand, in the words of the help.
    pub command: &'static str,
    /// What only the broken subject has.
    pub defect: &'static str,
    pub ask: Ask,
    pub look: Look,
    /// The open bead of a command that does not look yet. The row is red until it does.
    pub gap: Option<&'static str>,
}

#[derive(Clone, Copy)]
pub enum Ask {
    /// Puts files into the folder, then runs the command with these words behind it.
    Files(fn(&Place), &'static str),
    /// Anything else, such as a service that has to be there first.
    Steps(fn(&Place) -> Answer),
}

#[derive(Clone, Copy)]
pub enum Look {
    /// The healthy and the broken subject have these exit codes, and `field` has these values.
    /// `*` stands for any value, but for the same one with each healthy subject.
    Differs {
        exits: [i32; 2],
        field: &'static str,
        says: [&'static str; 2],
    },
    /// Prints a built-in example. `data_source` has to say so.
    Fixture,
    /// Prints the same everywhere, with this text, which tells what it is.
    Static(&'static str),
}

/// A row whose two subjects give `field` these values.
pub const fn row(
    command: &'static str,
    defect: &'static str,
    ask: Ask,
    exits: [i32; 2],
    field: &'static str,
    says: [&'static str; 2],
) -> Row {
    Row {
        command,
        defect,
        ask,
        look: Look::Differs { exits, field, says },
        gap: None,
    }
}

/// A row that stays red until the command looks: `bead` is the open bead about it.
pub const fn known_gap(bead: &'static str, row: Row) -> Row {
    Row {
        gap: Some(bead),
        ..row
    }
}

/// A command that prints a built-in example.
pub const fn fixture(command: &'static str, words: &'static str) -> Row {
    without_subject(command, words, Look::Fixture)
}

/// A command that prints the same everywhere, with `text` in it.
pub const fn fixed(command: &'static str, words: &'static str, text: &'static str) -> Row {
    without_subject(command, words, Look::Static(text))
}

const fn without_subject(command: &'static str, words: &'static str, look: Look) -> Row {
    Row {
        command,
        defect: "none: the command reads no subject",
        ask: Ask::Files(|_| (), words),
        look,
        gap: None,
    }
}

/// What became of a row. Only the first is a pass, apart from fixtures and static commands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    AsExpected,
    OnlySomethingElseDiffers,
    OutputsAreEqual,
    NotRun,
    DeclaredFixtureOrStatic,
    WronglyDeclared,
}

/// A new folder that only its owner may enter, and that goes with the run.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        loop {
            let number = NEXT.fetch_add(1, Ordering::Relaxed);
            let name = format!("cli-contrast-{}-{number}", std::process::id());
            let path = std::env::temp_dir().join(name);
            match std::fs::DirBuilder::new().mode(0o700).create(&path) {
                // Without symbolic links, because some commands refuse a path that has one.
                Ok(()) => return Self(path.canonicalize().expect("the folder of a run")),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("create {}: {error}", path.display()),
            }
        }
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The folder, the home and the subject of one run.
pub struct Place {
    pub broken: bool,
    command: &'static str,
    program: Program,
    programs: &'static [Program],
    secrets: Mutex<Vec<String>>,
    outputs: AtomicUsize,
    services: Mutex<Vec<Service>>,
    /// Behind the services, so that they end before their folder goes.
    folder: Folder,
}

#[derive(Clone, Debug, Default)]
pub struct Answer {
    pub line: String,
    pub exit: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// A program that ends with its place, with all processes that it started. The number is that of
/// the files with its output.
struct Service(Child, usize);

impl Service {
    /// Waits for the end of the program, but not forever.
    fn exit_code(&mut self) -> Option<i32> {
        let started = Instant::now();
        while started.elapsed() < PATIENT {
            if let Some(status) = self.0.try_wait().expect("wait for the program") {
                return exit_code(status);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        None
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .args(["-KILL", "--", &format!("-{}", self.0.id())])
            .stderr(Stdio::null())
            .status();
        let _ = self.0.wait();
    }
}

/// A signal counts as in a shell: 143 stands for SIGTERM.
fn exit_code(status: ExitStatus) -> Option<i32> {
    let signal = || status.signal().map(|signal| 128 + signal);
    status.code().or_else(signal)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The folders of the programs, with that of the running Cargo first: the `cargo` and `rustc` of a
/// toolchain do not need the home of the user, as those of rustup do.
fn search_path() -> OsString {
    let cargo = std::env::var_os("CARGO").map(PathBuf::from);
    let cargo = cargo.and_then(|path| path.parent().map(Path::to_owned));
    let others = std::env::var_os("PATH").unwrap_or_default();
    let folders = cargo.into_iter().chain(std::env::split_paths(&others));
    std::env::join_paths(folders).expect("a search path")
}

/// The program and its words, without the environment.
fn shown_command(command: &Command) -> String {
    let program = Path::new(command.get_program()).file_name();
    let program = program.unwrap_or_else(|| command.get_program());
    let words = std::iter::once(program).chain(command.get_args());
    let words: Vec<_> = words.map(|word| word.to_string_lossy()).collect();
    words.join(" ")
}

impl Place {
    fn new(programs: &'static [Program], program: Program, row: &Row, broken: bool) -> Self {
        let folder = Folder::new();
        for name in ["work", "home", "tmp", "log"] {
            std::fs::create_dir(folder.0.join(name)).expect("create the folders of a run");
        }
        Self {
            broken,
            command: row.command,
            program,
            programs,
            secrets: Mutex::default(),
            outputs: AtomicUsize::new(0),
            services: Mutex::default(),
            folder,
        }
    }

    /// The working directory. Its name says nothing about the subject.
    pub fn dir(&self) -> PathBuf {
        self.folder.0.join("work")
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir().join(name)
    }

    /// The absolute path of a file in the working directory, for the command line.
    pub fn arg(&self, name: &str) -> String {
        let path = self.path(name);
        path.to_str().expect("a UTF-8 path").to_owned()
    }

    pub fn write(&self, name: &str, content: impl AsRef<[u8]>) {
        let path = self.path(name);
        std::fs::create_dir_all(path.parent().expect("a folder")).expect("create a folder");
        std::fs::write(&path, content).unwrap_or_else(|error| panic!("write {name}: {error}"));
    }

    /// Writes `healthy` or `broken`, whichever this place is for.
    pub fn plant(&self, name: &str, healthy: impl AsRef<[u8]>, broken: impl AsRef<[u8]>) {
        if self.broken {
            self.write(name, broken);
        } else {
            self.write(name, healthy);
        }
    }

    /// Only the owner may read the file. Its text never appears in a row.
    pub fn secret(&self, name: &str, content: &str) {
        self.write(name, content);
        self.mode(name, 0o600);
        self.hide(content);
    }

    pub fn hide(&self, text: &str) {
        lock(&self.secrets).push(text.trim().to_owned());
    }

    pub fn mode(&self, name: &str, mode: u32) {
        let permissions = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(self.path(name), permissions).expect("set the mode");
    }

    /// `program` in this place: no variable and no configuration of the user.
    pub fn program(&self, program: &str) -> Command {
        let known = self.programs.iter().find(|known| known.name == program);
        let mut command = Command::new(known.map_or(program, |known| known.path));
        command
            .current_dir(self.dir())
            .env_clear()
            .env("PATH", search_path())
            .env("HOME", self.folder.0.join("home"))
            .env("TMPDIR", self.folder.0.join("tmp"))
            .env("CARGO_NET_OFFLINE", "true")
            .env("LC_ALL", "C");
        command
    }

    /// The command of the row with these words behind it.
    pub fn command(&self, words: &[&str]) -> Command {
        let mut command = self.program(self.program.name);
        command.args(self.program.options);
        command.args(self.command.split_whitespace()).args(words);
        command
    }

    /// Runs the command of the row with these words behind it.
    pub fn ask(&self, words: &str) -> Answer {
        let words: Vec<&str> = words.split_whitespace().collect();
        self.run(&mut self.command(&words))
    }

    /// Runs the command of this name beside that of the row. It has to work, to prepare the subject.
    pub fn first(&self, command: &str, words: &str) -> Answer {
        let group = self.command.rsplit_once(' ').map_or("", |(group, _)| group);
        let words = group.split(' ').chain([command]).chain(words.split(' '));
        let mut command = self.program(self.program.name);
        command.args(self.program.options);
        let done = self.run(command.args(words.filter(|word| !word.is_empty())));
        assert_eq!(done.exit, Some(0), "to prepare the subject: {done:?}");
        done
    }

    /// Starts a program as a process group of its own, with files for what it prints.
    fn start(&self, command: &mut Command) -> Service {
        let number = self.outputs.fetch_add(1, Ordering::Relaxed);
        let file = |stream| File::create(self.output(number, stream)).expect("an output file");
        let child = command
            .stdin(Stdio::null())
            .stdout(file("out"))
            .stderr(file("err"))
            .process_group(0)
            .spawn();
        let line = shown_command(command);
        Service(
            child.unwrap_or_else(|error| panic!("{line}: {error}")),
            number,
        )
    }

    fn output(&self, number: usize, stream: &str) -> PathBuf {
        let name = format!("{number}.{stream}");
        self.folder.0.join("log").join(name)
    }

    fn printed(&self, line: &str, exit: Option<i32>, number: usize) -> Answer {
        let text = |stream| {
            let bytes = std::fs::read(self.output(number, stream)).expect("the output");
            String::from_utf8_lossy(&bytes).into_owned()
        };
        Answer {
            line: line.to_owned(),
            exit,
            stdout: text("out"),
            stderr: text("err"),
        }
    }

    /// Runs a program to its end, or for as long as anybody may wait.
    pub fn run(&self, command: &mut Command) -> Answer {
        let mut program = self.start(command);
        let exit = program.exit_code();
        let number = program.1;
        drop(program);
        self.printed(&shown_command(command), exit, number)
    }

    /// Starts a service and returns what stands behind `ready` in its output, up to the first
    /// character of `end`. A service that ends before it is ready gives its answer instead.
    pub fn serve(
        &self,
        command: &mut Command,
        ready: &str,
        end: &[char],
    ) -> Result<String, Answer> {
        let line = shown_command(command);
        let mut service = self.start(command);
        let rest = self.wait_for(&line, &mut service, ready)?;
        lock(&self.services).push(service);
        let word = rest.split(end).next().unwrap_or_default().trim();
        Ok(word.to_owned())
    }

    /// What stands behind `text` in the output of the service, or all of it if it ends without.
    fn wait_for(&self, line: &str, service: &mut Service, text: &str) -> Result<String, Answer> {
        let started = Instant::now();
        loop {
            let ended = service.0.try_wait().expect("ask for the service");
            let printed = self.printed(line, ended.and_then(exit_code), service.1);
            for output in [&printed.stdout, &printed.stderr] {
                // Whole lines, so that no address is cut in the middle.
                let lines = output.rfind('\n').map_or("", |last| &output[..last]);
                if let Some((_, rest)) = lines.split_once(text) {
                    return Ok(rest.to_owned());
                }
            }
            if ended.is_some() || started.elapsed() > PATIENT {
                return Err(printed);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Waits until the last service of this place has said `text`.
    pub fn hear(&self, text: &str) {
        let service = lock(&self.services).pop();
        let mut service = service.expect("a service");
        let heard = self.wait_for(self.command, &mut service, text);
        lock(&self.services).push(service);
        if let Err(answer) = heard {
            panic!("the service never said {text:?}: {answer:?}");
        }
    }

    /// Asks the last service of this place to end, and returns all that it said.
    pub fn stop_service(&self) -> Answer {
        self.end_of_service("until SIGTERM")
    }

    /// Waits for the last service of this place to end by itself, and returns all that it said.
    pub fn service_ends(&self) -> Answer {
        self.end_of_service("to its end")
    }

    fn end_of_service(&self, how: &str) -> Answer {
        let service = lock(&self.services).pop();
        let mut service = service.expect("a service");
        if how.ends_with("SIGTERM") {
            let _ = Command::new("kill")
                .args(["-TERM", &service.0.id().to_string()])
                .status();
        }
        let exit = service.exit_code();
        self.printed(&format!("{} {how}", self.command), exit, service.1)
    }

    /// Without the folder of the run and without secrets.
    fn shown(&self, text: &str) -> String {
        let mut text = text.replace(&*self.folder.0.to_string_lossy(), "RUN");
        for secret in lock(&self.secrets).iter().filter(|text| !text.is_empty()) {
            text = text.replace(secret, "SECRET");
        }
        text
    }

    fn for_a_row(&self, answer: &Answer) -> Answer {
        Answer {
            line: self.shown(&answer.line),
            exit: answer.exit,
            stdout: self.shown(&answer.stdout),
            stderr: self.shown(&answer.stderr),
        }
    }
}

/// JSON, JSON lines, or the text as it is.
fn parsed(text: &str) -> Value {
    if let Ok(value) = serde_json::from_str(text) {
        return value;
    }
    let lines = text.lines().filter(|line| !line.trim().is_empty());
    let lines: Result<Vec<Value>, _> = lines.map(serde_json::from_str).collect();
    lines.map_or_else(|_| json!(text), |lines| json!(lines))
}

impl Answer {
    /// `/json/pointer` into stdout, `!/json/pointer` into stderr, `@event/json/pointer` into the
    /// last line of stdout with this `event`, or `~text`: what stands behind this text in the first
    /// line of either that has it. `-` if there is no such thing.
    pub fn field(&self, field: &str) -> String {
        let name = field.trim_start_matches(['~', '!', '@']);
        let found = match &field[..field.len() - name.len()] {
            "~" => {
                let mut lines = self.stdout.lines().chain(self.stderr.lines());
                let rest = lines.find_map(|line| line.split_once(name));
                rest.map(|(_, rest)| json!(rest.trim()))
            }
            "!" => parsed(&self.stderr).pointer(name).cloned(),
            "@" => {
                let (event, pointer) = name.split_at(name.find('/').unwrap_or(name.len()));
                let lines = self.stdout.lines().map(parsed);
                let mut lines = lines.filter(|line| line["event"] == event);
                lines
                    .next_back()
                    .and_then(|line| line.pointer(pointer).cloned())
            }
            _ => parsed(&self.stdout).pointer(field).cloned(),
        };
        match found {
            None => "-".to_owned(),
            Some(Value::String(text)) => text,
            Some(value) => value.to_string(),
        }
    }

    /// The outputs without times, for the question whether anything differs at all.
    fn without_times(&self) -> [Value; 2] {
        fn clean(value: &mut Value) {
            match value {
                Value::Object(members) => {
                    members.retain(|key, _| !is_time(key));
                    members.values_mut().for_each(clean);
                }
                Value::Array(items) => items.iter_mut().for_each(clean),
                _ => {}
            }
        }
        [&self.stdout, &self.stderr].map(|text| {
            let mut value = parsed(text);
            if let Value::String(text) = &value {
                // In plain text a time cannot be told from another number.
                value = json!(text.replace(|c: char| c.is_ascii_digit(), "0"));
            }
            clean(&mut value);
            value
        })
    }

    fn in_a_row(&self) -> Value {
        let cut = |text: &str| {
            if text.len() <= SHOWN {
                return text.to_owned();
            }
            let end = (0..=SHOWN).rev().find(|at| text.is_char_boundary(*at));
            let shown = &text[..end.unwrap_or(0)];
            format!("{shown} [{} of {} bytes]", shown.len(), text.len())
        };
        json!({
            "command": self.line,
            "exit_code": self.exit,
            "stdout": cut(&self.stdout),
            "stderr": cut(&self.stderr),
        })
    }
}

/// The name of a member that holds a moment or a duration.
fn is_time(key: &str) -> bool {
    let words = ["elapsed", "duration", "timestamp", "latency"];
    words.iter().any(|word| key.contains(word))
        || key.ends_with("_at")
        || key.ends_with("_unix_ms")
        || key == "ts"
}

/// The service of the row was not there: nothing was asked.
fn unavailable(answer: &Answer) -> bool {
    let kind = answer.field("!/type");
    kind.ends_with("_unavailable") || kind.ends_with("_unreachable")
}

/// Compares the two answers. The text says what is wrong, and is empty for a pass.
pub fn judge(look: &Look, healthy: &Answer, broken: &Answer) -> (Verdict, String) {
    let equal = healthy.exit == broken.exit && healthy.without_times() == broken.without_times();
    match *look {
        Look::Differs { exits, field, says } => {
            if unavailable(healthy) {
                let text = "the service was not there, and the row names no bead for that";
                return (Verdict::NotRun, text.to_owned());
            }
            let values = [healthy.field(field), broken.field(field)];
            let fits = |at: usize| says[at] == "*" || says[at] == values[at];
            let told = values[0] != values[1] && fits(0) && fits(1);
            if told && [healthy.exit, broken.exit] == exits.map(Some) {
                return (Verdict::AsExpected, String::new());
            }
            if equal {
                let text = format!(
                    "the outputs are equal: `{field}` is {:?} in both",
                    values[0]
                );
                return (Verdict::OutputsAreEqual, text);
            }
            let text = format!(
                "only something else differs: `{field}` is {values:?}, expected {says:?}; the \
                 exit codes are {:?}, expected {exits:?}",
                [healthy.exit, broken.exit]
            );
            (Verdict::OnlySomethingElseDiffers, text)
        }
        Look::Fixture => {
            let says_so = |answer: &Answer| {
                answer.exit == Some(0) && answer.field("/data_source") == "fixture"
            };
            if says_so(healthy) && says_so(broken) {
                return (Verdict::DeclaredFixtureOrStatic, String::new());
            }
            let text = "a fixture whose output has no `data_source` that says so";
            (Verdict::WronglyDeclared, text.to_owned())
        }
        Look::Static(text) => {
            if equal && healthy.exit == Some(0) && healthy.stdout.contains(text) {
                return (Verdict::DeclaredFixtureOrStatic, String::new());
            }
            let text = format!("a static command: both outputs have to be equal and say {text:?}");
            (Verdict::WronglyDeclared, text)
        }
    }
}

struct Outcome {
    verdict: Verdict,
    error: String,
    healthy: Answer,
    broken: Answer,
}

fn answer(programs: &'static [Program], program: Program, row: &Row, broken: bool) -> Answer {
    let place = Place::new(programs, program, row, broken);
    let answer = match row.ask {
        Ask::Files(prepare, words) => {
            prepare(&place);
            place.ask(words)
        }
        Ask::Steps(steps) => steps(&place),
    };
    place.for_a_row(&answer)
}

fn outcome(programs: &'static [Program], program: Program, row: &Row) -> Outcome {
    let healthy = answer(programs, program, row, false);
    let broken = answer(programs, program, row, true);
    let (mut verdict, mut error) = judge(&row.look, &healthy, &broken);
    if let Look::Differs { field, says, .. } = row.look
        && verdict == Verdict::AsExpected
        && says[0] == "*"
    {
        // A field that is new in every run also differs when nobody looked at the subject.
        let again = answer(programs, program, row, false).field(field);
        if again != healthy.field(field) {
            verdict = Verdict::OnlySomethingElseDiffers;
            error = format!("only chance: `{field}` also differs between two healthy subjects");
        }
    }
    Outcome {
        verdict,
        error,
        healthy,
        broken,
    }
}

fn line_for(programs: &'static [Program], program: Program, row: &Row) -> Value {
    let started = Instant::now();
    let result = std::panic::catch_unwind(|| outcome(programs, program, row));
    let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut line = json!({
        "step": format!("{} {}", program.name, row.command),
        "defect": row.defect,
        "expected_outcome": "passed",
        "duration_ms": elapsed,
    });
    let mut error = match result {
        Ok(outcome) => {
            line["verdict"] = json!(format!("{:?}", outcome.verdict));
            line["healthy"] = outcome.healthy.in_a_row();
            line["broken"] = outcome.broken.in_a_row();
            outcome.error
        }
        Err(panic) => {
            line["verdict"] = json!(format!("{:?}", Verdict::NotRun));
            let text = panic.downcast_ref::<String>().map(String::as_str);
            let text = text.or_else(|| panic.downcast_ref::<&str>().copied());
            let text = text.unwrap_or("a panic without a text");
            format!("the subject could not be prepared: {text}")
        }
    };
    if let Some(bead) = row.gap {
        line["known_gap"] = json!(bead);
        error = if error.is_empty() {
            format!("{bead} is listed as a known gap, but the command looks now")
        } else {
            format!("known gap {bead}: {error}")
        };
    }
    let outcome = if error.is_empty() { "passed" } else { "failed" };
    line["observed_outcome"] = json!(outcome);
    if !error.is_empty() {
        line["error"] = json!(error);
    }
    line
}

/// Asks each command about its two subjects, several beside each other, and gives a line for each.
pub fn lines_for(programs: &'static [Program], program: Program, rows: &[Row]) -> Vec<Value> {
    let next = AtomicUsize::new(0);
    let lines = Mutex::new(Vec::new());
    let threads = std::thread::available_parallelism().map_or(2, usize::from);
    std::thread::scope(|scope| {
        for _ in 0..threads.min(rows.len()).min(8) {
            scope.spawn(|| {
                while let Some(row) = rows.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let line = line_for(programs, program, row);
                    lock(&lines).push(line);
                }
            });
        }
    });
    lines.into_inner().unwrap_or_else(PoisonError::into_inner)
}

/// Panics unless every line is green.
pub fn demand(lines: &[Value]) {
    let wrong = lines.iter().filter(|line| line.get("error").is_some());
    let wrong = wrong.map(|line| format!("{}: {}", line["step"], line["error"]));
    let wrong: Vec<String> = wrong.collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Asks the commands of one test, prints a row for each behind `E2E_ROW `, and panics if one is
/// not what it should be.
pub fn check(
    programs: &'static [Program],
    program: Program,
    scenario: &str,
    test: &str,
    rows: &[Row],
) {
    let mut lines = lines_for(programs, program, rows);
    let mut count = BTreeMap::<String, usize>::new();
    let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
    for line in &mut lines {
        line["schema_version"] = json!("e2e-row-v1");
        line["bead_id"] = json!("asupersync-bi2462.262");
        line["scenario_id"] = json!(scenario);
        line["test"] = json!(test);
        line["commit"] = json!(commit);
        line["replay_pointer"] = json!(format!("scripts/run_cli_contrast_e2e.sh {test}"));
        println!("E2E_ROW {line}");
        let verdict = line["verdict"].as_str().unwrap_or_default().to_owned();
        *count.entry(verdict).or_default() += 1;
    }
    println!("CLI_CONTRAST_COUNT {scenario} {count:?}");
    demand(&lines);
}

/// Every subcommand that the help of the program shows, however deep.
pub fn commands(program: Program) -> BTreeSet<String> {
    fn below(program: Program, path: &str, found: &mut BTreeSet<String>) {
        let help = Command::new(program.path)
            .args(path.split_whitespace())
            .arg("--help")
            .output()
            .expect("run --help");
        let help = String::from_utf8(help.stdout).expect("a UTF-8 help text");
        let names = subcommands(&help);
        if names.is_empty() {
            assert!(!path.is_empty(), "{} --help lists no command", program.name);
            found.insert(path.to_owned());
        }
        for name in names {
            below(program, format!("{path} {name}").trim_start(), found);
        }
    }
    let mut found = BTreeSet::new();
    below(program, "", &mut found);
    found
}

/// The names in the section `Commands:` of a help text.
fn subcommands(help: &str) -> Vec<String> {
    help.lines()
        .skip_while(|line| *line != "Commands:")
        .skip(1)
        .take_while(|line| !line.is_empty())
        .filter(|line| line.starts_with("  ") && !line.starts_with("   "))
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| *name != "help")
        .map(str::to_owned)
        .collect()
}

/// The rows of these tables: those of the known gaps, or all others.
pub fn rows_of(tables: &[&[Row]], known_gaps: bool) -> Vec<Row> {
    let rows = tables.iter().copied().flatten().copied();
    rows.filter(|row| row.gap.is_some() == known_gaps).collect()
}

/// What is wrong with the table: commands without a row, and rows without a command.
pub fn missing(shipped: &BTreeSet<String>, rows: &[Row]) -> Vec<String> {
    let listed = rows.iter().map(|row| row.command.to_owned());
    let listed: BTreeSet<String> = listed.collect();
    let without_row = shipped.difference(&listed);
    let without_command = listed.difference(shipped);
    without_row
        .map(|command| format!("`{command}` is shipped and has no row"))
        .chain(without_command.map(|command| format!("`{command}` has a row and is not shipped")))
        .collect()
}

/// A lab scenario: a supervised worker fails once, and its supervisor may restart it so often.
pub fn worker_that_fails_once(restarts: u8) -> String {
    format!(
        "schema_version: 1\n\
         id: one-failure\n\
         description: a worker that fails once\n\
         lab: {{seed: 42, worker_count: 1, max_steps: 10000}}\n\
         chaos: {{preset: \"off\"}}\n\
         participants:\n  \
         - {{name: owner, role: supervisor, properties: {{max_restarts: {restarts}}}}}\n  \
         - {{name: child, role: worker, properties: {{fail_times: 1}}}}\n"
    )
}
