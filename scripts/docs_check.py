#!/usr/bin/env python3
"""Documentation checks: broken relative links, non-English text, private addresses.

Usage: python3 scripts/docs_check.py [ROOT ...]

Scans every *.md file under each ROOT (default: the current directory) and fails when:
  - a relative link or image points to a file or directory that does not exist,
    or to a heading anchor that does not exist in the target Markdown file;
  - a backticked repo-relative file path (`server/pkg/x.go`, `web/src/...`) names a file that
    does not exist; paths are tried from the repository root, `server/`, `web/`, `web/console/` and
    the page's own folder. Intentional examples go in scripts/docs_check_paths_allow.txt
    (one pattern per line, `path` or `file.md: path`, `*` matches anything; `#` starts a comment);
  - the text contains Vietnamese letters (documentation is English only);
  - the text contains a private IPv4 host address in 192.168.0.0/16 or 172.16.0.0/12,
    or an internal host name. 10.0.0.0/8 stays allowed because design documents use
    it to explain private-range handling (NAT, scan zones); network ranges in CIDR
    notation are allowed too.
    Use example.com and the documentation ranges 192.0.2.0/24, 198.51.100.0/24,
    203.0.113.0/24 and 2001:db8::/32 instead.

Files listed in scripts/docs_check_allow.txt (one path per line, relative to the
repository root, `#` starts a comment) are skipped. Use it only for a file an open pull
request is already fixing, with the pull request number in the comment, and remove the
entry when it merges.

A line that genuinely needs a private address (for example a page that explains how
private ranges are handled) can carry the marker `docs-check: allow-private` in an HTML
comment on the same line.

The glossary (server/docs/glossary.md) is the one page allowed to carry Vietnamese: it records
the Vietnamese console wording of every term.
"""
import fnmatch
import os
import re
import sys

SKIP_DIRS = {".git", "node_modules", "_site", "vendor", ".jekyll-cache", "changelog.d", "testdata"}
SKIP_FILES = {"CHANGELOG.md"}

VIETNAMESE = re.compile(r"[ăđơưĂĐƠƯẠ-ỹ]")
PRIVATE_IP = re.compile(
    r"(?<![\d.])(192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?![\d.]|/\d)"
)
INTERNAL_HOSTS = re.compile(r"manhnv\.com|\.internal\.openctem", re.IGNORECASE)
# The language's own name is allowed (for example in a list of console languages).
LANGUAGE_NAMES = re.compile("Tiếng Việt")
ALLOW_PRIVATE = "docs-check: allow-private"
# The glossary gives each term's Vietnamese console wording on purpose.
VIETNAMESE_ALLOWED = {os.path.normpath("server/docs/glossary.md")}

LINK = re.compile(r"!?\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
REF_DEF = re.compile(r"^\s*\[[^\]]+\]:\s*(\S+)", re.MULTILINE)
SPLIT_LINK = re.compile(r"^[^\[`]*\]\((?!\s)[^)\s]+\)")
FENCE = re.compile(r"^\s*(```|~~~)")


PATH_SPAN = re.compile(r"`([^`\s]+)`")
PATH_EXT = re.compile(r"\.(go|sql|tsx?|mjs|json|ya?ml|sh|py|md)$")
# Only a path that starts at a real top-level folder is checked; "routes/x.go" style
# shorthand names a file inside a folder the sentence already named.
PATH_ROOTS = {"server", "web", "internal", "pkg", "cmd", "migrations", "docs", "src", "deploy",
              "scripts", "tools", "e2e", "console", ".github", ".claude", ".githooks", "api"}
PATH_BASES = ["", "server", "web", os.path.join("web", "console")]
PATH_ALLOW_FILE = "docs_check_paths_allow.txt"


def load_path_allow():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), PATH_ALLOW_FILE)
    allowed = set()
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                entry = line.split("#", 1)[0].strip()
                if entry:
                    allowed.add(entry)
    return allowed


def path_exists(src, ref, root):
    ref = ref.split("#", 1)[0].split(":", 1)[0]
    for base in PATH_BASES:
        if os.path.exists(os.path.join(root, base, ref)):
            return True
    return os.path.exists(os.path.join(os.path.dirname(src), ref))


def check_paths(path, line, lineno, errors, root, allow):
    for m in PATH_SPAN.finditer(line):
        ref = m.group(1).rstrip(".,;:)")
        if "/" not in ref or not PATH_EXT.search(ref.split("#", 1)[0].split(":", 1)[0]):
            continue
        if ref.split("/", 1)[0] not in PATH_ROOTS:
            continue
        if re.search(r"[*<>{}$|\\]|\.\.\.|NNN|^(https?:|~|/)|^\.\./|\bYYYY", ref):
            continue
        if path_exists(path, ref, root):
            continue
        rel = os.path.relpath(path, root)
        if any(fnmatch.fnmatchcase(ref, a) or fnmatch.fnmatchcase(f"{rel}: {ref}", a) for a in allow):
            continue
        errors.append(f"{path}:{lineno}: path `{ref}` does not exist (fix it, or list it in scripts/{PATH_ALLOW_FILE})")


def slugify(heading):
    """GitHub/kramdown-style anchor for a heading."""
    text = re.sub(r"<[^>]+>", "", heading).strip().lower()
    text = re.sub(r"[`*_~]", "", text)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def anchors_of(path, cache={}):
    if path not in cache:
        found = set()
        seen = {}
        in_fence = False
        try:
            with open(path, encoding="utf-8") as fh:
                for line in fh:
                    if FENCE.match(line):
                        in_fence = not in_fence
                        continue
                    if in_fence:
                        continue
                    m = re.match(r"^#{1,6}\s+(.*?)\s*#*\s*$", line)
                    if m:
                        slug = slugify(m.group(1))
                        n = seen.get(slug, 0)
                        seen[slug] = n + 1
                        found.add(slug if n == 0 else f"{slug}-{n}")
                    for a in re.findall(r"""(?:id|name)=["']([^"']+)["']""", line):
                        found.add(a)
                    for a in re.findall(r"\{:\s*#([\w-]+)\s*\}", line):
                        found.add(a)
        except OSError:
            pass
        cache[path] = found
    return cache[path]


def resolve(src, target):
    base = os.path.dirname(src)
    path = os.path.normpath(os.path.join(base, target))
    candidates = [path]
    if target.endswith("/") or os.path.isdir(path):
        candidates += [os.path.join(path, "index.md"), os.path.join(path, "README.md")]
    if not os.path.splitext(path)[1]:
        candidates += [path + ".md", path + ".html"]
    for c in candidates:
        if os.path.isfile(c):
            return c
    if os.path.isdir(path):
        return path
    return None


def check_file(path, errors, root=".", allow=frozenset()):
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    in_fence = False
    vietnamese_ok = any(os.path.normpath(path).endswith(a) for a in VIETNAMESE_ALLOWED)
    for lineno, line in enumerate(text.splitlines(), 1):
        if not vietnamese_ok and VIETNAMESE.search(LANGUAGE_NAMES.sub("", line)):
            errors.append(f"{path}:{lineno}: non-English (Vietnamese) text")
        if ALLOW_PRIVATE not in line:
            m = PRIVATE_IP.search(line)
            if m:
                errors.append(f"{path}:{lineno}: private IP address {m.group(1)} (use 192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24)")
            m = INTERNAL_HOSTS.search(line)
            if m:
                errors.append(f"{path}:{lineno}: internal host name {m.group(0)}")
        if FENCE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        check_paths(path, line, lineno, errors, root, allow)
        if SPLIT_LINK.search(line):
            errors.append(f"{path}:{lineno}: link text spans lines (keep [text](target) on one line)")
        targets = [m.group(1) for m in LINK.finditer(line)]
        targets += [m.group(1) for m in REF_DEF.finditer(line)]
        for target in targets:
            if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.IGNORECASE) or target.startswith("//"):
                continue  # absolute URL, mailto:, etc.
            if "{{" in target or "{%" in target:
                continue  # Liquid
            file_part, _, anchor = target.partition("#")
            if target.startswith("/"):
                continue  # site-absolute permalink; checked by the Jekyll build
            dest = path if not file_part else resolve(path, file_part)
            if dest is None:
                errors.append(f"{path}:{lineno}: broken link {target}")
                continue
            if anchor and dest.endswith(".md") and anchor not in anchors_of(dest):
                errors.append(f"{path}:{lineno}: missing anchor #{anchor} in {os.path.relpath(dest)}")


def load_allowlist():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "docs_check_allow.txt")
    allowed = set()
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                entry = line.split("#", 1)[0].strip()
                if entry:
                    allowed.add(os.path.normpath(entry))
    return allowed


def main(roots):
    errors = []
    count = 0
    allowed = load_allowlist()
    path_allow = load_path_allow()
    skipped = 0
    for root in roots or ["."]:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for name in filenames:
                if name.endswith(".md") and name not in SKIP_FILES:
                    path = os.path.join(dirpath, name)
                    if os.path.normpath(os.path.relpath(path, root)) in allowed:
                        skipped += 1
                        continue
                    count += 1
                    check_file(path, errors, root, path_allow)
    if skipped:
        print(f"docs-check: skipped {skipped} allow-listed files (scripts/docs_check_allow.txt)")
    for e in errors:
        print(e)
    print(f"docs-check: {count} files, {len(errors)} problems")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
