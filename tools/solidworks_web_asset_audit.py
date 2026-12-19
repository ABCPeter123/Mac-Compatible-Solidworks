"""Audit static web references in authenticated SOLIDWORKS installation media.

Only counts and fixed categories are reported. The audit does not execute
vendor files or retain filenames, HTML, URLs, or private logs.
"""
from __future__ import annotations

import argparse
from html.parser import HTMLParser
import json
from pathlib import Path
import posixpath
import re
from urllib.parse import unquote, urlsplit
import zipfile

from scripts.solidworks_manager_extraction import extract, plan, verified_manager_engine
import os

MAX_DOCUMENTS = 128
MAX_DOCUMENT_BYTES = 256 * 1024
MAX_REFS_PER_DOCUMENT = 512
EXTENSIONS = {".html": "document", ".htm": "document", ".js": "script", ".css": "style"}


class References(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.base = False
        self.refs = []
        self.truncated = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        tag = tag.casefold()
        if tag == "base" and "href" in attrs:
            self.base = True
        key = ("src" if tag in {"script", "iframe", "frame"} else
               "href" if tag in {"link", "a"} else None)
        if key is None or not isinstance(attrs.get(key), str):
            return
        if len(self.refs) >= MAX_REFS_PER_DOCUMENT:
            self.truncated = True
            return
        self.refs.append(attrs[key])


def decode_document(data):
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")


def audit(root: Path, entries) -> dict:
    files = {"/".join(parts).casefold() for _, parts, directory in entries if not directory}
    docs = [(parts, info) for info, parts, directory in entries
            if not directory and parts[0].casefold() == "sldim"
            and Path(parts[-1]).suffix.casefold() in {".html", ".htm"}]
    result = {
        "schema": 1, "documents": len(docs), "examined": 0, "skipped_base": 0,
        "skipped_limit": 0, "parse_failures": 0, "external": 0, "rooted_or_dynamic": 0,
        "relative": {k: {"resolved": 0, "unresolved": 0} for k in ("document", "script", "style")},
        "locations": {"english": 0, "html_folder": 0, "entry_candidate": 0},
    }
    for index, (parts, info) in enumerate(docs):
        folded = [p.casefold() for p in parts]
        if folded[1:3] == ["lang", "english"]:
            result["locations"]["english"] += 1
        if "html" in folded[:-1]:
            result["locations"]["html_folder"] += 1
        if folded[-1] in {"index.html", "index.htm", "default.html", "default.htm",
                          "home.html", "home.htm"}:
            result["locations"]["entry_candidate"] += 1
        if index >= MAX_DOCUMENTS or info.file_size > MAX_DOCUMENT_BYTES:
            result["skipped_limit"] += 1
            continue
        try:
            with root.joinpath(*parts).open("rb") as stream:
                data = stream.read(MAX_DOCUMENT_BYTES + 1)
            if len(data) > MAX_DOCUMENT_BYTES:
                result["skipped_limit"] += 1
                continue
            parser = References()
            parser.feed(decode_document(data))
            parser.close()
        except (OSError, ValueError, AssertionError):
            result["parse_failures"] += 1
            continue
        result["examined"] += 1
        if parser.base:
            result["skipped_base"] += 1
            continue
        if parser.truncated:
            result["skipped_limit"] += 1
        for ref in parser.refs:
            ref = ref.strip().replace("\\", "/")
            if not ref or ref.startswith("#"):
                continue
            if re.search(r"[{}]|<%|%>", ref):
                result["rooted_or_dynamic"] += 1
                continue
            try:
                url = urlsplit(ref)
            except ValueError:
                result["rooted_or_dynamic"] += 1
                continue
            if url.scheme or url.netloc:
                result["external"] += 1
                continue
            path = unquote(url.path)
            kind = EXTENSIONS.get(posixpath.splitext(path)[1].casefold())
            if not kind:
                continue
            if path.startswith("/") or "\\" in path:
                result["rooted_or_dynamic"] += 1
                continue
            resolved = posixpath.normpath(posixpath.join(*parts[:-1], path)).casefold()
            if resolved == ".." or resolved.startswith("../"):
                result["rooted_or_dynamic"] += 1
                continue
            result["relative"][kind]["resolved" if resolved in files else "unresolved"] += 1
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--media", required=True, type=Path)
    p.add_argument("--destination", required=True, type=Path)
    args = p.parse_args()
    try:
        report = extract(args.media, os.environ.get("SWCOMPAT_INSTALLER_SHA256", ""), args.destination)
        verified_manager_engine(args.destination, report)
        with zipfile.ZipFile(args.media) as archive:
            entries, _, _ = plan(archive)
        print(json.dumps(audit(args.destination, entries), sort_keys=True))
        return 0
    except Exception:
        # Never include paths, media content or exception text in CI output.
        print("SWCOMPAT_WEB_ASSET_AUDIT=UNAVAILABLE")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
