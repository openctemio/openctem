#!/usr/bin/env python3
"""Build the assistant's product help from a checkout of the documentation site.

Usage: python3 scripts/help_index.py <docs checkout> (make help-index DOCS=...)

Writes internal/app/assistant/helpdocs/index.json.gz: the guides split by
heading, with the documentation commit they came from. The API embeds the file
and searches it itself, so an answer about the product needs no network. The
output depends only on the input, so a rebuild without a change is no diff.
"""
import gzip
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "internal/app/assistant/helpdocs/index.json.gz"
# The guides for people who use or run the product. Developer, API, legal and
# release pages do not answer "how do I".
DIRS = ["start", "overview", "user-guide", "scanning", "sensors", "identity", "jira",
        "pentest", "console", "configuration", "security"]
SKIP = ("identity/authorization/features/",)  # generated permission tables
MAX = 1600


def front_matter(text):
    m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    if not m:
        return {}, text
    meta = dict(re.findall(r"^(\w+):\s*(.+?)\s*$", m.group(1), re.M))
    return {k: v.strip("\"'") for k, v in meta.items()}, text[m.end():]


def slug(heading):
    """The site's own heading anchors (kramdown)."""
    s = re.sub(r"^[^a-zA-Z]+", "", heading)
    return re.sub(r"[^a-zA-Z0-9 -]", "", s).replace(" ", "-").lower()


def clean(text):
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    text = re.sub(r"\{%.*?%\}|\{\{.*?\}\}|\{:.*?\}", "", text, flags=re.S)
    text = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"</?[a-zA-Z][^>]*>", "", text)
    text = re.sub(r"\*\*|`", "", text)
    return re.sub(r"\n{3,}", "\n\n", text).strip()


def pieces(text):
    """Cut a long section at paragraph ends."""
    out, cur = [], ""
    for para in text.split("\n\n"):
        while len(para) > MAX:
            cut = para.rfind("\n", 0, MAX)
            cut = cut if cut > 0 else MAX
            out, cur, para = out + ([cur] if cur else []) + [para[:cut]], "", para[cut:].strip()
        if cur and len(cur) + len(para) > MAX:
            out.append(cur)
            cur = ""
        cur = f"{cur}\n\n{para}".strip()
    return out + ([cur] if cur else [])


def sections(body):
    heading, buf, fence = "", [], False
    for line in body.splitlines():
        if line.lstrip().startswith("```"):
            fence = not fence
            continue
        m = None if fence else re.match(r"^(#{1,3})\s+(.+?)\s*#*$", line)
        if m:
            yield heading, "\n".join(buf)
            heading, buf = clean(m.group(2)), []
        else:
            buf.append(line)
    yield heading, "\n".join(buf)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    docs = pathlib.Path(sys.argv[1]).resolve()
    commit = subprocess.run(["git", "-C", str(docs), "rev-parse", "HEAD"], check=True,
                            capture_output=True, text=True).stdout.strip()
    chunks = []
    for d in DIRS:
        for f in sorted((docs / d).rglob("*.md")):
            rel = f.relative_to(docs).as_posix()
            if rel.startswith(SKIP) or f.name.startswith("_"):
                continue
            meta, body = front_matter(f.read_text(encoding="utf-8"))
            page = rel[:-3]
            page = page[:-len("/index")] if page.endswith("/index") else page
            title = clean(meta.get("title", "")) or page
            for heading, text in sections(body):
                text = clean(text)
                if len(text) < 40:
                    continue
                anchor = "" if not heading or heading == title else "#" + slug(heading)
                for i, piece in enumerate(pieces(text)):
                    chunks.append({"id": page + anchor + (f"~{i + 1}" if i else ""),
                                   "page": title, "heading": heading, "text": piece})
    seen, unique = set(), []
    for c in chunks:
        if c["id"] not in seen:
            seen.add(c["id"])
            unique.append(c)
    data = json.dumps({"commit": commit, "chunks": unique}, ensure_ascii=False, separators=(",", ":")).encode()
    OUT.write_bytes(gzip.compress(data, 9, mtime=0))
    print(f"{OUT.relative_to(ROOT)}: {len(unique)} sections from {commit[:12]}, {OUT.stat().st_size // 1024} KiB")


if __name__ == "__main__":
    main()
