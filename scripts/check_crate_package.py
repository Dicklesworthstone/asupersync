#!/usr/bin/env python3
"""Is every crate that we publish complete, and does crates.io take it?

A package can lack a module file and still pass `cargo publish --dry-run`, which builds the default features only:
0.5.0 and 0.6.0 of asupersync went out like that (asupersync-b1dgjj). And nothing in Cargo knows the size limit of
crates.io, which the crate crossed unnoticed (asupersync-bi2462.170). Eight more crates went out without their licence
(asupersync-bi2462.314). This script finds all three without a build.

usage: check_crate_package.py [--rev COMMIT] [--since COMMIT] [PACKAGE...]   the packages Cargo would make of a commit
       check_crate_package.py --crate FILE.crate...                          packages that Cargo has made
options: --limit BYTES (the limit of crates.io), --unused (name the files that no build reads)

A module file is needed when some feature set and some target reach it with cfg(test) off. The modules are followed
from src/lib.rs, the programs, the packaged examples and build.rs. The LICENSE of a package has to be the one in the
root of the project, with --crate the one of this checkout. The size of a commit is an estimate, within one percent of
the real file; --crate reads the real one. Exit codes: 0 fine, 1 a finding, 2 it could not run.
"""
import argparse
import gzip
import io
import posixpath
import re
import subprocess
import sys
import tarfile
import tomllib
import zlib
from pathlib import Path

LIMIT = 10 * 1024 * 1024  # crates.io, compressed, for every crate without an exception
ROOT = Path(__file__).resolve().parent.parent

LITERAL = re.compile(r"""
      //[^\n]*
    | /\*
    | \bb?r(?P<hash>\#*)"
    | b?"(?:[^"\\]|\\.)*"
    | b?'(?:[^'\\\n]|\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.))'
""", re.X | re.S)
TOKEN = re.compile(r"""
      \#!?\[
    | (?P<mod>\bmod\s+(?:r\#)?(?P<name>[A-Za-z_]\w*)\s*(?=[;{]))
    | (?P<include>\binclude(?:_str|_bytes)?!\s*[(\[{])
    | [{}()\[\];,]
""", re.X)
FROM_ROOT = re.compile(r'\s*concat!\s*\(\s*env!\s*\(\s*"CARGO_MANIFEST_DIR"\s*\)\s*,\s*"/?([^"]+)"\s*,?\s*\)\s*,?\s*', re.S)


def blank(text):
    """TEXT without comments and the insides of literals; every offset stays the same."""
    out, at = [], 0
    while found := LITERAL.search(text, at):
        start, end = found.span()
        if found.group() == "/*":
            depth, end = 1, start + 2
            while depth and (step := re.compile(r"/\*|\*/").search(text, end)):
                depth += 1 if step.group() == "/*" else -1
                end = step.end()
            end = len(text) if depth else end
        elif found.group("hash") is not None:
            close = text.find('"' + found.group("hash"), end)
            end = len(text) if close < 0 else close + 1 + len(found.group("hash"))
        out += [text[at:start], re.sub(r"[^\n]", " ", text[start:end])]
        at = end
    return "".join(out) + text[at:]


def arguments(text):
    """The parts of a cfg list, split at its outer commas."""
    parts, depth, quoted, last = [], 0, False, 0
    for at, char in enumerate(text):
        if char == '"':
            quoted = not quoted
        elif not quoted:
            depth += (char in "([{") - (char in ")]}")
            if char == "," and not depth:
                parts.append(text[last:at])
                last = at + 1
    return [part.strip() for part in [*parts, text[last:]] if part.strip()]


def holds(expression):
    """A cfg expression with `test` off: True, False, or None when a feature or the target decides."""
    call = re.fullmatch(r"(all|any|not)\s*\((.*)\)", expression.strip(), re.S)
    if not call:
        return False if expression.strip() == "test" else None
    values = [holds(part) for part in arguments(call.group(2))]
    if call.group(1) == "not":
        return None if values[0] is None else not values[0]
    decisive = call.group(1) == "any"
    return decisive if decisive in values else None if None in values else not decisive


def test_only(attribute):
    cfg = re.fullmatch(r"cfg\s*\((.*)\)", attribute, re.S)
    return attribute in ("test", "bench") or bool(cfg) and holds(cfg.group(1)) is False


def references(text):
    """The file modules and includes of one source that a build without tests reads.

    A module is (name, path attribute, enclosing inline modules, line, cfg), an include is (argument, line)."""
    plain = blank(text)
    modules, includes = [], []
    blocks = [(True, None)]  # is it built, and the name of an inline module
    pending, inside, at = [], 0, 0  # attributes of the next item, open brackets in that item
    while found := TOKEN.search(plain, at):
        token, at = found.group(), found.end()
        if token.startswith("#") or found.group("include"):
            depth, end = 1, len(plain)
            for bracket in re.compile(r"[\[\](){}]").finditer(plain, at):
                depth += 1 if bracket.group() in "[({" else -1
                if not depth:
                    end = bracket.end()
                    break
            body, at = text[at:end - 1].strip(), end
            if token == "#![":
                if test_only(body):
                    if len(blocks) == 1:
                        return [], []
                    blocks[-1] = (False, blocks[-1][1])
            elif token == "#[":
                if not inside:
                    pending.append(body)
            elif blocks[-1][0] and not any(map(test_only, pending)):
                includes.append((body, text.count("\n", 0, found.start()) + 1))
            continue
        built = blocks[-1][0] and not any(map(test_only, pending))
        if found.group("mod"):
            path = next((given.group(1) for given in (re.fullmatch(r'path\s*=\s*"([^"]+)"', a) for a in pending) if given), None)
            if path:
                path = re.sub(r"\\u\{([0-9a-fA-F]+)\}", lambda code: chr(int(code.group(1), 16)), path)
            if plain[at] == "{":
                blocks.append((built, path or found.group("name")))
                at += 1
            elif built:
                cfg = "; ".join(attribute for attribute in pending if attribute.startswith("cfg"))
                line = text.count("\n", 0, found.start()) + 1
                modules.append((found.group("name"), path, [name for _, name in blocks if name], line, cfg))
            pending, inside = [], 0
        elif token in "{}":
            if token == "{":
                blocks.append((built, None))
            elif len(blocks) > 1:
                blocks.pop()
            pending, inside = [], 0
        elif token in "([":
            inside += 1
        elif token in ")]":
            inside = max(0, inside - 1)
        elif not inside:
            pending = []
    return modules, includes


def follow(files, roots):
    """Returns (files a build may read, what is missing, includes this script cannot resolve)."""
    needed, missing, unknown = set(), [], []
    queue = [(root, True, None) for root in roots]
    while queue:
        name, owns_folder, asked = queue.pop()
        if name in needed:
            continue
        if name not in files:
            missing.append(f"{asked} -> {name}")
            continue
        needed.add(name)
        if not name.endswith((".rs", ".inc")):
            continue
        folder, base = posixpath.split(name)
        modules, includes = references(files[name].decode("utf-8", "replace"))
        for module, path, parents, line, cfg in modules:
            asked = f"{name}:{line} mod {module} (cfg: {cfg or 'none'})"
            inner = posixpath.join(folder if owns_folder else posixpath.join(folder, base[:-3]), *parents)
            if path:
                queue.append((posixpath.normpath(posixpath.join(inner if parents else folder, path)), True, asked))
                continue
            flat, nested = posixpath.join(inner, f"{module}.rs"), posixpath.join(inner, module, "mod.rs")
            queue.append((nested, True, asked) if nested in files and flat not in files else (flat, False, asked))
        for argument, line in includes:
            literal, from_root = re.fullmatch(r'\s*"([^"]+)"\s*,?\s*', argument), FROM_ROOT.fullmatch(argument)
            if literal or from_root:
                target = posixpath.normpath(posixpath.join(folder, literal.group(1))) if literal else from_root.group(1)
                queue.append((target, owns_folder, f"{name}:{line} include"))
            else:
                unknown.append(f"{name}:{line} {' '.join(argument.split())[:90]}")
    return needed, sorted(set(missing)), unknown


def pattern(text):
    """An `include` or `exclude` pattern of Cargo.toml, which follows .gitignore: (does it match, expression)."""
    body = text.lstrip("!")
    anchored = "/" in body.rstrip("/")
    parts = {"**/": "(?:.*/)?", "**": ".*", "*": "[^/]*", "?": "[^/]"}
    expression = re.sub(r"\*\*/|\*\*|\*|\?|[^*?]+", lambda m: parts.get(m.group(), re.escape(m.group())), body.strip("/"))
    return not text.startswith("!"), re.compile(("" if anchored else "(?:.*/)?") + expression + "(?:/.*)?")


class Commit:
    """The files of one commit, read through Git: the state of the checkout does not matter."""

    def __init__(self, revision):
        self.revision = self.git("rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}").decode().strip()
        self.names = [name for name in self.git("ls-tree", "-r", "--full-tree", "--name-only", "-z", self.revision).decode().split("\0") if name]

    @staticmethod
    def git(*command, data=None):
        return subprocess.run(["git", "-C", str(ROOT), *command], input=data, check=True, capture_output=True).stdout

    def read(self, names):
        asked = "".join(f"{self.revision}:{name}\n" for name in names).encode()
        out, found, at = self.git("cat-file", "--batch", data=asked), {}, 0
        for name in names:
            end = out.index(b"\n", at)
            size = int(out[at:end].rsplit(b" ", 1)[1])
            found[name] = out[end + 1:end + 1 + size]
            at = end + size + 2
        return found

    def packages(self):
        """Every crate of the workspace that may be published: name -> its folder."""
        members = tomllib.loads(self.read(["Cargo.toml"])["Cargo.toml"].decode())["workspace"]["members"]
        manifests = self.read([posixpath.normpath(posixpath.join(member, "Cargo.toml")) for member in members])
        found = {}
        for path, text in manifests.items():
            package = tomllib.loads(text.decode())["package"]
            if package.get("publish", True):
                found[package["name"]] = posixpath.dirname(path)
        return found

    def package(self, folder):
        """The files that Cargo would pack from FOLDER, by their names in the package."""
        prefix = f"{folder}/" if folder else ""
        names = [name[len(prefix):] for name in self.names if name.startswith(prefix)]
        others = tuple(name[:-len("Cargo.toml")] for name in names if name.endswith("/Cargo.toml"))
        manifest = tomllib.loads(self.read([f"{prefix}Cargo.toml"])[f"{prefix}Cargo.toml"].decode())["package"]
        include, exclude = ([pattern(text) for text in manifest.get(key, [])] for key in ("include", "exclude"))
        chosen = []
        for name in names:
            keep = not include
            for matches, expression in include or [(not matches, expression) for matches, expression in exclude]:
                keep = matches if expression.fullmatch(name) else keep
            if keep and not name.startswith(others) or name in ("Cargo.toml", "Cargo.lock"):
                chosen.append(name)
        read = self.read([prefix + name for name in chosen])
        files = {name[len(prefix):]: body for name, body in read.items()}
        return {**files, "Cargo.toml.orig": files["Cargo.toml"], ".cargo_vcs_info.json": b"{}"}


def packed(files):
    """The compressed size that Cargo's archive of FILES would have."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as archive:
        for name in sorted(files):
            entry = tarfile.TarInfo(f"package-0.0.0/{name}")
            entry.size, entry.mode, entry.mtime = len(files[name]), 0o644, 1153704088
            archive.addfile(entry, io.BytesIO(files[name]))
    return len(gzip.compress(raw.getvalue(), 9))


def roots(files):
    manifest = tomllib.loads(files["Cargo.toml"].decode())
    named = [target.get("path") for kind in ("bin", "example") for target in manifest.get(kind, [])]
    named += [manifest.get("lib", {}).get("path"), manifest["package"].get("build") or None]
    found = [name for name in files if re.fullmatch(r"build\.rs|src/(?:lib|main)\.rs|(?:src/bin|examples)/(?:[^/]+|[^/]+/main)\.rs", name)]
    return sorted({name for name in [*named, *found] if name in files})


def report(name, files, licence, size, limit, before, show_unused):
    """Prints one package and returns the number of findings."""
    needed, missing, unknown = follow(files, roots(files))
    weight = {path: len(zlib.compress(body, 6)) for path, body in files.items()}
    unused = sorted((path for path in files if path.startswith("src/") and path not in needed), key=lambda path: -weight[path])
    print(f"{name}: {size:,} bytes, {len(files)} files, {size / limit:.1%} of the limit of {limit:,}")
    for line in missing:
        print(f"  {name}: {line} NOT PACKAGED")
    unlicensed = "LICENSE" not in files or files["LICENSE"] != licence
    if unlicensed:
        print(f"  {name}: LICENSE {'DIFFERS from the one of the project' if 'LICENSE' in files else 'MISSING'}")
    if size > limit:
        print(f"  {name}: TOO LARGE by {size - limit:,} bytes")
    if before:
        print(f"  {size - before[1]:+,} bytes since {before[0]}")
    if size > limit // 2:
        print("  largest: " + ", ".join(f"{path} {weight[path]:,}" for path in sorted(weight, key=lambda path: -weight[path])[:10]))
    if unused:
        print(f"  {len(unused)} files that no build reads, {sum(weight[path] for path in unused):,} bytes")
        for path in unused if show_unused else []:
            print(f"    {weight[path]:8,} {path}")
    for line in unknown:
        print(f"  {name}: {line} CANNOT BE FOLLOWED")
    return len(missing) + unlicensed + (size > limit) + len(unknown)


def main():
    parser = argparse.ArgumentParser(usage=__doc__.split("usage: ")[1].split("\n\n")[0])
    parser.add_argument("packages", nargs="*")
    parser.add_argument("--rev", default="HEAD")
    parser.add_argument("--since")
    parser.add_argument("--crate", action="store_true")
    parser.add_argument("--limit", type=int, default=LIMIT)
    parser.add_argument("--unused", action="store_true")
    options = parser.parse_args()
    findings = 0
    if options.crate:
        if not options.packages:
            parser.error("--crate needs a file")
        licence = (ROOT / "LICENSE").read_bytes()
        for path in map(Path, options.packages):
            data = path.read_bytes()
            with tarfile.open(fileobj=io.BytesIO(gzip.decompress(data))) as archive:
                files = {m.name.split("/", 1)[1]: archive.extractfile(m).read() for m in archive.getmembers() if m.isfile()}
            findings += report(path.name, files, licence, len(data), options.limit, None, options.unused)
    else:
        commit = Commit(options.rev)
        earlier = Commit(options.since) if options.since else None
        known = commit.packages()
        licence = commit.read(["LICENSE"])["LICENSE"] if "LICENSE" in commit.names else None
        if wrong := sorted(set(options.packages) - set(known)):
            parser.error(f"no publishable package {', '.join(wrong)}; there are {', '.join(known)}")
        for name in options.packages or known:
            before = None
            if earlier and name in (folders := earlier.packages()):
                before = (options.since, packed(earlier.package(folders[name])))
            files = commit.package(known[name])
            findings += report(name, files, licence, packed(files), options.limit, before, options.unused)
    print(f"PACKAGE CHECK {'RED' if findings else 'GREEN'}: {findings} findings")
    return int(bool(findings))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, subprocess.CalledProcessError, tomllib.TOMLDecodeError, KeyError) as error:
        detail = getattr(error, "stderr", b"") or b""
        print(f"check_crate_package.py could not run: {error!r} {detail.decode(errors='replace').strip()}", file=sys.stderr)
        sys.exit(2)
