//! Shared, ordered source selection for local senders and SSH pulls.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

use asupersync::net::atp::transport_common::{FilterRule, FilterSet};
use clap::{ArgMatches, Args, Command, Error, FromArgMatches, error::ErrorKind};

#[derive(Clone, Debug)]
enum Rule {
    Include(String),
    Exclude(String),
}

impl Rule {
    fn pattern(pattern: &str) -> Result<String, String> {
        if pattern.trim_matches('/').is_empty() {
            return Err("expected a nonempty path pattern".into());
        }
        Ok(pattern.to_owned())
    }

    fn include(pattern: &str) -> Result<Self, String> {
        Self::pattern(pattern).map(Self::Include)
    }

    fn exclude(pattern: &str) -> Result<Self, String> {
        Self::pattern(pattern).map(Self::Exclude)
    }

    fn parse(line: &str) -> Result<Self, String> {
        let line = line.trim();
        if let Some(pattern) = line.strip_prefix('+') {
            Self::include(pattern.trim())
        } else if let Some(pattern) = line.strip_prefix('-') {
            Self::exclude(pattern.trim())
        } else {
            Err("expected '+ PATTERN' or '- PATTERN'".into())
        }
    }
}

#[derive(Args)]
struct SelectionFlags {
    /// Skip matching paths. Excluded directories are pruned. First matching rule wins.
    #[arg(long, value_name = "PATTERN", value_parser = Rule::exclude)]
    exclude: Vec<Rule>,
    /// Keep matching paths before a broader exclusion. Include needed parent directories too.
    #[arg(long, value_name = "PATTERN", value_parser = Rule::include)]
    include: Vec<Rule>,
    /// Add an ordered '+ PATTERN' or '- PATTERN' rule. Unmatched paths are included.
    #[arg(long, value_name = "RULE", allow_hyphen_values = true, value_parser = Rule::parse)]
    filter: Vec<Rule>,
    /// Insert rules from a local UTF-8 file here, one per line. Blank lines and # comments are ignored.
    #[arg(long, value_name = "FILE")]
    filter_from: Vec<PathBuf>,
}

#[derive(Debug, Default)]
pub(super) struct SourceSelection(Vec<Rule>);

impl Args for SourceSelection {
    fn augment_args(cmd: Command) -> Command {
        SelectionFlags::augment_args(cmd)
    }

    fn augment_args_for_update(cmd: Command) -> Command {
        SelectionFlags::augment_args_for_update(cmd)
    }
}

impl FromArgMatches for SourceSelection {
    fn from_arg_matches(matches: &ArgMatches) -> Result<Self, Error> {
        let mut selection = Self::default();
        selection.update_from_arg_matches(matches)?;
        Ok(selection)
    }

    fn update_from_arg_matches(&mut self, matches: &ArgMatches) -> Result<(), Error> {
        let flags = SelectionFlags::from_arg_matches(matches)?;
        // Clap stores repeatable options by name. Merge their original argument
        // indices so mixing --include, --exclude and rule files preserves order.
        let mut groups = Vec::new();
        for (name, rules) in [
            ("include", flags.include),
            ("exclude", flags.exclude),
            ("filter", flags.filter),
        ] {
            if let Some(indices) = matches.indices_of(name) {
                groups.extend(indices.zip(rules.into_iter().map(|rule| vec![rule])));
            }
        }
        if let Some(indices) = matches.indices_of("filter_from") {
            for (index, path) in indices.zip(flags.filter_from) {
                let invalid = |reason: String| {
                    Error::raw(
                        ErrorKind::ValueValidation,
                        format!("{}: {reason}", path.display()),
                    )
                };
                let file = File::open(&path).map_err(|e| invalid(e.to_string()))?;
                let mut rules = Vec::new();
                for (i, line) in BufReader::new(file).lines().enumerate() {
                    let at_line = |reason| invalid(format!("line {}: {reason}", i + 1));
                    let line = line.map_err(|e| at_line(e.to_string()))?;
                    let line = line.trim();
                    if !line.is_empty() && !line.starts_with('#') {
                        rules.push(Rule::parse(line).map_err(at_line)?);
                    }
                }
                groups.push((index, rules));
            }
        }
        groups.sort_unstable_by_key(|(index, _)| *index);
        self.0
            .extend(groups.into_iter().flat_map(|(_, rules)| rules));
        Ok(())
    }
}

impl SourceSelection {
    pub(super) fn compile(&self) -> FilterSet {
        FilterSet::with_rules(
            self.0
                .iter()
                .map(|rule| match rule {
                    Rule::Include(pattern) => FilterRule::include(pattern),
                    Rule::Exclude(pattern) => FilterRule::exclude(pattern),
                })
                .collect(),
        )
    }

    pub(super) fn append_sender_args(&self, args: &mut Vec<String>) {
        // Rule files belong to the initiating machine, including for pull.
        // Forward each expanded pattern as one literal, option-bound argument.
        args.extend(self.0.iter().map(|rule| match rule {
            Rule::Include(pattern) => format!("--include={pattern}"),
            Rule::Exclude(pattern) => format!("--exclude={pattern}"),
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use std::fs;

    #[derive(Parser)]
    struct CommandLine {
        #[command(flatten)]
        selection: SourceSelection,
    }

    #[test]
    fn intermixed_rules_and_files_preserve_first_match_and_literal_remote_argv() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("selection rules");
        fs::write(
            &path,
            "# for backup\r\n\r\n+ /src/\r\n+ /src/main.rs\r\n- /src/**\r\n",
        )
        .unwrap();
        let args = CommandLine::try_parse_from([
            "select",
            "--exclude=*.tmp",
            "--filter-from",
            path.to_str().unwrap(),
            "--filter",
            "+ /keep 'this'",
            "--include=--secret",
            "--exclude=*",
        ])
        .unwrap();
        let filter = args.selection.compile();
        assert!(filter.is_path_included("src/main.rs"));
        assert!(!filter.is_path_included("src/skip.rs"));
        assert!(filter.is_path_included("keep 'this'"));
        assert!(filter.is_path_included("--secret"));
        assert!(!filter.is_path_included("hidden/elsewhere"));
        let mut forwarded = Vec::new();
        args.selection.append_sender_args(&mut forwarded);
        assert_eq!(
            forwarded,
            [
                "--exclude=*.tmp",
                "--include=/src/",
                "--include=/src/main.rs",
                "--exclude=/src/**",
                "--include=/keep 'this'",
                "--include=--secret",
                "--exclude=*",
            ]
        );
        let remote = CommandLine::try_parse_from(
            std::iter::once("select").chain(forwarded.iter().map(String::as_str)),
        )
        .unwrap();
        assert_eq!(remote.selection.compile(), filter);
        let reversed =
            CommandLine::try_parse_from(["select", "--filter", "- *", "--include=keep"]).unwrap();
        assert!(!reversed.selection.compile().is_path_included("keep"));
    }

    #[test]
    fn rule_files_refuse_unreadable_invalid_and_non_utf8_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("selection");
        let parse = || {
            CommandLine::try_parse_from(["select", "--filter-from", path.to_str().unwrap()])
                .err()
                .unwrap()
                .to_string()
        };
        assert!(parse().contains(path.to_str().unwrap()));
        for bytes in [
            b"+ keep\ninvalid".as_slice(),
            b"+ keep\n- ///",
            b"+ keep\n+ \xff",
        ] {
            fs::write(&path, bytes).unwrap();
            let message = parse();
            assert!(
                message.contains(path.to_str().unwrap()) && message.contains("line 2"),
                "{message}"
            );
        }
        assert!(CommandLine::try_parse_from(["select", "--filter", "- "]).is_err());
    }
}
