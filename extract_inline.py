#!/usr/bin/env python3
"""Move inline <script> blocks out of the built index.html.

Trunk emits a small inline module that imports the generated JS and starts the
WASM. Inline code forces `script-src 'unsafe-inline'` into the CSP, and that is
the weakest part of the app's privacy story: the pairing token lives in
localStorage, so one injected inline script would read it.

This runs after `trunk build --release`. It rewrites each executable inline
script to an external file, and adds a sha256 for any inline block that has to
stay (the JSON-LD block, which must remain in the page for crawlers).

Anything it cannot handle is reported and the build fails, rather than silently
shipping a page that the stricter CSP will break.
"""

from __future__ import annotations

import base64
import hashlib
import re
import sys
from pathlib import Path

DIST = Path("dist")
INDEX = DIST / "index.html"
HEADERS = DIST / "_headers"

SCRIPT_RE = re.compile(r"<script(?P<attrs>[^>]*)>(?P<body>.*?)</script>", re.S)

# Script types the browser never executes; these may stay inline, with a hash.
INERT_TYPES = ("application/ld+json", "application/json", "text/template")


def sha256_token(body: str) -> str:
    digest = hashlib.sha256(body.encode("utf-8")).digest()
    return "'sha256-" + base64.b64encode(digest).decode("ascii") + "'"


def main() -> int:
    if not INDEX.exists():
        print("extract_inline: dist/index.html not found", file=sys.stderr)
        return 1

    html = INDEX.read_text(encoding="utf-8")
    extracted = 0
    hashes: list[str] = []

    def replace(match: re.Match[str]) -> str:
        nonlocal extracted
        attrs = match.group("attrs")
        body = match.group("body")

        if "src=" in attrs:
            return match.group(0)  # already external

        if not body.strip():
            return match.group(0)

        if any(t in attrs for t in INERT_TYPES):
            hashes.append(sha256_token(body))
            return match.group(0)

        extracted += 1
        name = "boot.js" if extracted == 1 else f"boot{extracted}.js"
        (DIST / name).write_text(body, encoding="utf-8")
        kind = "module" if "module" in attrs else "text/javascript"
        return f'<script type="{kind}" src="/{name}"></script>'

    html = SCRIPT_RE.sub(replace, html)
    INDEX.write_text(html, encoding="utf-8")

    # Any inline script left after this pass would be blocked by the stricter
    # CSP, so treat it as a build failure rather than a silent blank page.
    leftover = [
        m.group(0)[:80]
        for m in SCRIPT_RE.finditer(html)
        if "src=" not in m.group("attrs")
        and m.group("body").strip()
        and not any(t in m.group("attrs") for t in INERT_TYPES)
    ]
    if leftover:
        print("extract_inline: unhandled inline scripts remain:", file=sys.stderr)
        for snippet in leftover:
            print("  " + snippet, file=sys.stderr)
        return 1

    if HEADERS.exists() and hashes:
        text = HEADERS.read_text(encoding="utf-8")
        marker = "script-src 'self' 'wasm-unsafe-eval'"
        if marker in text:
            text = text.replace(marker, marker + " " + " ".join(hashes), 1)
            HEADERS.write_text(text, encoding="utf-8")
        else:
            print(
                "extract_inline: script-src marker not found in _headers; "
                "the JSON-LD hash was not applied",
                file=sys.stderr,
            )

    print(f"extract_inline: externalised {extracted} script(s), hashed {len(hashes)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
