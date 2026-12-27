#!/usr/bin/env python3
"""Generate the checked Asupersync API surface map artifact.

The artifact is a deterministic root-surface map built from `src/lib.rs`, the
first sentence of the documentation behind each export, and the curated
entry-point config. An entry point is a Cargo example or integration test, so
that `example.command` builds and runs it.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any


SCHEMA_VERSION = "api-surface-map-v1"
DEFAULT_CONFIG = Path("scripts/api_surface_map_config_v1.json")
DEFAULT_LIB = Path("src/lib.rs")
DEFAULT_OUTPUT = Path("artifacts/api_surface_map_v1.json")

PUB_MOD = re.compile(r"^\s*pub\s+mod\s+([A-Za-z0-9_]+)\s*;")
PUB_MOD_INLINE = re.compile(r"^\s*pub\s+mod\s+([A-Za-z0-9_]+)\s*\{")
PUB_USE_START = re.compile(r"^\s*pub\s+use\s+(.+)")
ENTRY_POINT = re.compile(r"(example|test)s/([A-Za-z0-9_]+)\.rs")
FEATURE = re.compile(r'feature\s*=\s*"([^"]+)"')


def repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def stable_dump(value: Any) -> str:
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def collect_cfg(lines: list[str], start: int) -> tuple[str | None, int]:
    line = lines[start].strip()
    if not line.startswith("#[cfg"):
        return None, start

    cfg_lines = [line]
    idx = start
    while not cfg_lines[-1].endswith("]") and idx + 1 < len(lines):
        idx += 1
        cfg_lines.append(lines[idx].strip())
    return " ".join(cfg_lines), idx


def feature_flags(cfg: str | None) -> list[str]:
    if not cfg:
        return []
    return sorted(set(FEATURE.findall(cfg)))


def classify(name: str, cfg: str | None, core_modules: set[str]) -> str:
    cfg_text = cfg or ""
    if "test" in cfg_text or "test-internals" in cfg_text:
        return "test-internals"
    if feature_flags(cfg_text):
        return "feature-gated"
    if "not(target_arch = \"wasm32\")" in cfg_text:
        return "native-only"
    if name in core_modules:
        return "core"
    return "preview"


def first_sentence(doc: list[str]) -> str:
    """The first sentence of a documentation comment, without its headings and link targets."""
    paragraph: list[str] = []
    for line in (line.strip() for line in doc):
        if line and not line.startswith("#"):
            paragraph.append(line)
        elif paragraph:
            break
    text = re.sub(r"\[([^\]]+)\](?:\([^)]*\)|\[[^\]]*\])?", r"\1", " ".join(paragraph))
    return re.split(r"(?<=[.!?])(?<!e\.g\.)(?<!i\.e\.)\s+(?=[A-Z`])", text, maxsplit=1)[0]


def use_targets(tree: str) -> list[tuple[list[str], str]]:
    """What `use` brings in: `a::{b, c as d}` gives (`a::b`, `b`) and (`a::c`, `d`). The name of a glob is `*`."""
    head, brace, rest = tree.partition("{")
    if not brace:
        path, _, alias = head.strip().partition(" as ")
        parts = [part.strip() for part in path.split("::")]
        parts = parts[:-1] if parts[-1] == "self" else parts
        return [(parts, alias.strip() or parts[-1])]
    prefix = [part.strip() for part in head.split("::") if part.strip()]
    items, depth, start = [], 0, 0
    body = rest.rsplit("}", 1)[0] + ","
    for place, letter in enumerate(body):
        depth += (letter == "{") - (letter == "}")
        if letter == "," and depth == 0:
            items.append(body[start:place])
            start = place + 1
    return [([*prefix, *path], name) for item in items if item.strip() for path, name in use_targets(item)]


class SourceDocs:
    """Finds the documentation of an exported path in the sources, across `pub use`."""

    def __init__(self, lib_rs: Path) -> None:
        self.crates = {"crate": lib_rs, "asupersync_macros": lib_rs.parents[1] / "asupersync-macros/src/lib.rs"}
        self.root = lib_rs
        self.texts: dict[Path, str] = {}

    def text(self, file: Path) -> str:
        if file not in self.texts:
            self.texts[file] = file.read_text(encoding="utf-8")
        return self.texts[file]

    def of(self, path: list[str]) -> str:
        return first_sentence(self.find(self.root, path, frozenset()) or [])

    def child(self, file: Path, name: str) -> Path | None:
        """The file of the module `name` that `file` declares."""
        declared = re.search(rf'(?:#\[path = "([^"]+)"\]\s*)?^[ \t]*(?:pub(?:\([^)]*\))?\s+)?mod {name};', self.text(file), re.M)
        if declared is None:
            return None
        if declared[1]:
            return file.parent / declared[1]
        folder = file.parent if file.name in ("lib.rs", "mod.rs") else file.with_suffix("")
        return next((path for path in (folder / f"{name}.rs", folder / name / "mod.rs") if path.is_file()), None)

    def find(self, file: Path, path: list[str], seen: frozenset[tuple[Path, str]]) -> list[str] | None:
        """The documentation lines behind `path` as code in `file` sees it. None: there is no such item."""
        name, *rest = path
        if (file, "::".join(path)) in seen:
            return None
        seen |= {(file, "::".join(path))}
        if name == "self":
            return self.find(file, rest, seen)
        if name == "super":
            above = file.parent if file.name != "mod.rs" else file.parent.parent
            parent = next((p for p in (above / "mod.rs", above.with_suffix(".rs"), above / "lib.rs") if p.is_file()), None)
            return self.find(parent, rest, seen) if parent else None
        if name in self.crates:
            return self.find(self.crates[name], rest, seen)
        module = self.child(file, name)
        if module is not None and rest:
            return self.find(module, rest, seen)
        if not rest:
            text = self.text(file)
            item = re.search(
                rf"^[ \t]*pub\s+(?:(?:async|const|unsafe)\s+)*"
                rf"(?:struct|enum|union|trait|fn|type|const|static|mod)\s+{name}\b|"
                rf"^[ \t]*(?:macro_rules!\s+|#\[proc_macro_derive\(){name}\b",
                text,
                re.M,
            )
            if item is not None:
                above = self.outer(text[: item.start()].splitlines())
                inner = self.text(module).splitlines() if module else text[item.end() :].splitlines()[1:]
                is_module = module is not None or re.search(rf"\bmod\s+{name}$", item[0]) is not None
                return above or (self.inner(inner) if is_module else [])
        for tree in re.findall(r"^[ \t]*pub(?:\([^)]*\))?\s+use\s+([^;]+);", self.text(file), re.M):
            for target, alias in use_targets(re.sub(r"//.*", "", tree)):
                onward = [*target, *rest] if alias == name else [*target[:-1], *path] if alias == "*" else None
                found = self.find(file, onward, seen) if onward else None
                if found is not None:
                    return found
        return None

    @staticmethod
    def outer(lines: list[str]) -> list[str]:
        """The `///` lines at the end of `lines`, past the attributes between them and the item."""
        doc: list[str] = []
        in_attribute = False
        for line in (line.strip() for line in reversed(lines)):
            if in_attribute or line.startswith("#["):
                in_attribute = not line.startswith("#[")
            elif line.endswith("]") and not line.startswith("//"):
                in_attribute = True
            elif line.startswith("///"):
                doc.append(line[3:])
            else:
                break
        return doc[::-1]

    @staticmethod
    def inner(lines: list[str]) -> list[str]:
        doc: list[str] = []
        for line in (line.strip() for line in lines):
            if line.startswith("//!"):
                doc.append(line[3:])
            elif doc:
                break
        return doc


def parse_root_exports(lib_rs: Path, config: dict[str, Any]) -> list[dict[str, Any]]:
    lines = lib_rs.read_text(encoding="utf-8").splitlines()
    docs = SourceDocs(lib_rs)
    core_modules = set(config.get("core_modules", []))
    module_docs = config.get("module_docs", {})
    exports: list[dict[str, Any]] = []
    pending_cfg: str | None = None
    idx = 0
    brace_depth = 0

    while idx < len(lines):
        if brace_depth > 0:
            brace_depth += lines[idx].count("{") - lines[idx].count("}")
            idx += 1
            continue

        cfg, cfg_end = collect_cfg(lines, idx)
        if cfg is not None:
            pending_cfg = cfg
            idx = cfg_end + 1
            continue

        line = lines[idx]
        mod_match = PUB_MOD.match(line)
        mod_inline_match = PUB_MOD_INLINE.match(line)
        use_match = PUB_USE_START.match(line)

        if mod_match or mod_inline_match:
            name = (mod_match or mod_inline_match).group(1)
            exports.append(
                {
                    "name": name,
                    "kind": "module",
                    "signature": f"pub mod {name}",
                    "doc": module_docs.get(name) or docs.of([name]),
                    "stability": classify(name, pending_cfg, core_modules),
                    "feature_flags": feature_flags(pending_cfg),
                    "cfg": pending_cfg,
                    "line": idx + 1,
                }
            )
            pending_cfg = None
            brace_depth += line.count("{") - line.count("}")
        elif use_match:
            start_line = idx + 1
            use_lines = [use_match.group(1).strip()]
            while ";" not in use_lines[-1] and idx + 1 < len(lines):
                idx += 1
                use_lines.append(lines[idx].strip())
            for target in expand_pub_use(" ".join(use_lines)):
                name = target.split("::", 1)[0].strip("{} ")
                exports.append(
                    {
                        "name": target,
                        "kind": "reexport",
                        "signature": f"pub use {target}",
                        "doc": docs.of(target.split("::")),
                        "stability": classify(name, pending_cfg, core_modules),
                        "feature_flags": feature_flags(pending_cfg),
                        "cfg": pending_cfg,
                        "line": start_line,
                    }
                )
            pending_cfg = None
        elif line.strip() and not line.strip().startswith("#["):
            pending_cfg = None
            brace_depth += line.count("{") - line.count("}")

        idx += 1

    return sorted(exports, key=lambda item: (item["kind"], item["name"], item["line"]))


def expand_pub_use(raw: str) -> list[str]:
    cleaned = raw.strip().rstrip(";").strip()
    if "::{" not in cleaned:
        return [cleaned]

    prefix, rest = cleaned.split("::{", 1)
    names = rest.rsplit("}", 1)[0]
    return [
        f"{prefix}::{name.strip()}"
        for name in names.split(",")
        if name.strip()
    ]


def entry_point_command(entry: dict[str, Any], manifest: dict[str, Any], root: Path) -> str:
    """The command that builds and runs an entry point: Cargo finds every example and every test by its file name."""
    use_case, path = entry["use_case"], entry["example_path"]
    target = ENTRY_POINT.fullmatch(path)
    if target is None:
        raise SystemExit(f"{use_case}: {path} is neither an example nor an integration test, so nothing runs it")
    if not (root / path).is_file():
        raise SystemExit(f"{use_case}: {path} does not exist")
    source = (root / path).read_text(encoding="utf-8")
    for symbol in entry["symbol"].split(" + "):
        name = re.findall(r"\w+", symbol)[-1]
        if not re.search(rf"\b{name}\b", source):
            raise SystemExit(f"{use_case}: {path} does not name {symbol}")
    kind, name = target.groups()
    declared = next((row for row in manifest.get(kind, []) if row["name"] == name), {})
    features = sorted({*declared.get("required-features", []), *entry.get("features", [])})
    if unknown := set(features) - manifest["features"].keys():
        raise SystemExit(f"{use_case}: Cargo.toml has no feature {', '.join(sorted(unknown))}")
    command = f"cargo {'run' if kind == 'example' else 'test'} --{kind} {name}"
    return f"{command} --features {','.join(features)}" if features else command


def build_entry_points(config: dict[str, Any], root: Path) -> list[dict[str, Any]]:
    manifest = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    entries = []
    for entry in config.get("entry_points", []):
        example_path = entry["example_path"]
        command = entry_point_command(entry, manifest, root)
        entries.append(
            {
                "use_case": entry["use_case"],
                "symbol": entry["symbol"],
                "summary": entry["summary"],
                "example": {
                    "path": example_path,
                    "exists": (root / example_path).exists(),
                    "command": command,
                },
            }
        )
    return sorted(entries, key=lambda item: item["use_case"])


def display_repo_path(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return str(path)


def build_map(config_path: Path, lib_rs: Path) -> dict[str, Any]:
    root = repo_root()
    config = load_json(config_path)
    entry_points = build_entry_points(config, root)
    root_exports = parse_root_exports(lib_rs, config)
    modules = [item for item in root_exports if item["kind"] == "module"]

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_by": "scripts/generate_api_surface_map.py",
        "generation": {
            "source_kind": "src-lib-rs-root-export-scan",
            "config_path": display_repo_path(config_path, root),
            "source_path": display_repo_path(lib_rs, root),
            "command": "rch exec -- python3 scripts/generate_api_surface_map.py --check",
            "notes": [
                "Default contract compares root public exports from src/lib.rs for fast drift detection.",
                "It has no methods and no signatures of functions; read rustdoc for those.",
            ],
        },
        "entry_points": entry_points,
        "root_exports": root_exports,
        "modules": modules,
        "counts": {
            "entry_points": len(config.get("entry_points", [])),
            "root_exports": len(root_exports),
            "modules": len(modules),
        },
    }


def main() -> int:
    root = repo_root()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=root / DEFAULT_CONFIG)
    parser.add_argument("--lib-rs", type=Path, default=root / DEFAULT_LIB)
    parser.add_argument("--output", type=Path, default=root / DEFAULT_OUTPUT)
    parser.add_argument("--check", action="store_true", help="Fail if output is stale")
    args = parser.parse_args()

    artifact = build_map(args.config, args.lib_rs)
    rendered = stable_dump(artifact)

    if args.check:
        try:
            current = args.output.read_text(encoding="utf-8")
        except FileNotFoundError:
            print(f"{args.output} is missing; regenerate without --check", file=sys.stderr)
            return 1
        if current != rendered:
            print(f"{args.output} is stale; rerun scripts/generate_api_surface_map.py", file=sys.stderr)
            return 1
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
