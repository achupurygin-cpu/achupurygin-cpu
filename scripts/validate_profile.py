#!/usr/bin/env python3
"""Validate the public GitHub profile README and its local assets.

The checks are intentionally dependency-free so the same script runs locally
and in GitHub Actions with a stock Python interpreter.

Rules enforced:
  * every local image exists and has alt text;
  * no external image hosts (all visuals live in this repository);
  * every external link uses an approved host;
  * no private project names, private repository URLs or secrets;
  * SVG assets contain no active content;
  * public copy stays in English and headings stay emoji-free.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
ASSETS = ROOT / "assets"

ALLOWED_EXTERNAL_HOSTS = {
    "github.com",
    "t.me",
    "chromewebstore.google.com",
    "amurmedtour.ru",
}

FORBIDDEN_PHRASES = {
    "fignetic": "legacy brand",
    "n8n": "legacy positioning",
    "tilda": "legacy positioning",
    "komarev": "third-party view counter",
    "capsule-render": "third-party banner generator",
    "shields.io": "third-party badge service",
    "icons8": "third-party icon host",
    "git.io": "discontinued URL shortener",
    "readme-typing-svg": "third-party animation",
    "localhost": "local URL",
    "127.0.0.1": "local URL",
    "0.0.0.0": "local URL",
}

# Only the profile repository itself is approved for public links right now.
# Add a repository here only after it has been approved for publication.
ALLOWED_OWN_REPOS = {"achupurygin-cpu"}

SECRET_PATTERNS = [
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"), "GitHub personal access token"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "GitHub fine-grained token"),
    (re.compile(r"\bgho_[A-Za-z0-9]{20,}\b"), "GitHub OAuth token"),
    (re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"), "API secret key"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private key"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "Slack token"),
]

EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b")
CYRILLIC_RE = re.compile(r"[\u0400-\u04FF]")
EMOJI_RE = re.compile(
    "[\U0001F000-\U0001FAFF\u2600-\u27BF\u2B00-\u2BFF\uFE0F\u200D]"
)
PRIVATE_REPO_RE = re.compile(
    r"github\.com/achupurygin-cpu/([A-Za-z0-9_.-]+)",
    re.IGNORECASE,
)
EXTERNAL_IMAGE_RE = re.compile(r"^(?:https?:)?//", re.IGNORECASE)

MD_IMAGE_RE = re.compile(r"!\[([^\]]*)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
HTML_IMG_RE = re.compile(r"<img\b[^>]*>", re.IGNORECASE)
MD_LINK_RE = re.compile(r"(?<!!)\[([^\]]*)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
HTML_A_RE = re.compile(r"<a\b[^>]*>", re.IGNORECASE)

SVG_FORBIDDEN = [
    (re.compile(r"<script\b", re.IGNORECASE), "script element"),
    (re.compile(r"<foreignObject\b", re.IGNORECASE), "foreignObject element"),
    (re.compile(r"<iframe\b", re.IGNORECASE), "iframe element"),
    (re.compile(r"<object\b", re.IGNORECASE), "object element"),
    (re.compile(r"<embed\b", re.IGNORECASE), "embed element"),
    (re.compile(r"\son[a-z]+\s*=", re.IGNORECASE), "inline event handler"),
    (re.compile(r"javascript\s*:", re.IGNORECASE), "javascript: URL"),
    (re.compile(r"(?:xlink:)?href\s*=\s*[\"']https?://", re.IGNORECASE), "external SVG reference"),
    (re.compile(r"<image\b[^>]*https?://", re.IGNORECASE), "external SVG image"),
]

IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".svg", ".avif"}
MAX_IMAGE_BYTES = 2 * 1024 * 1024

errors: list[str] = []
checks = 0


def check(condition: bool, message: str) -> None:
    global checks
    checks += 1
    if not condition:
        errors.append(message)


def attr(tag: str, name: str) -> str | None:
    match = re.search(rf"\b{name}\s*=\s*(?:\"([^\"]*)\"|'([^']*)')", tag, re.IGNORECASE)
    if not match:
        return None
    return match.group(1) if match.group(1) is not None else match.group(2)


def local_path(reference: str) -> Path:
    clean = reference.split("#", 1)[0].split("?", 1)[0]
    return (ROOT / clean).resolve()


def is_inside_root(path: Path) -> bool:
    try:
        path.relative_to(ROOT)
        return True
    except ValueError:
        return False


def validate_image(reference: str, alt: str, source: str) -> None:
    check(reference != "", f"{source}: image without src")
    if not reference:
        return
    if EXTERNAL_IMAGE_RE.match(reference):
        errors.append(f"{source}: external image is not allowed: {reference}")
        return
    check(bool(alt.strip()), f"{source}: image is missing alt text: {reference}")
    path = local_path(reference)
    check(is_inside_root(path), f"{source}: asset escapes repository root: {reference}")
    check(path.is_file(), f"{source}: image does not exist: {reference}")
    if path.is_file():
        check(
            path.suffix.lower() in IMAGE_SUFFIXES,
            f"{source}: unsupported image format: {reference}",
        )
        check(
            path.stat().st_size <= MAX_IMAGE_BYTES,
            f"{source}: image exceeds 2 MB: {reference}",
        )


def validate_link(reference: str, source: str) -> None:
    if reference.startswith("#"):
        return
    parsed = urlparse(reference)
    if parsed.scheme in ("http", "https"):
        host = (parsed.hostname or "").lower()
        check(host in ALLOWED_EXTERNAL_HOSTS, f"{source}: external host not approved: {reference}")
        check(parsed.username is None and parsed.password is None, f"{source}: link contains credentials")
        return
    if parsed.scheme:
        errors.append(f"{source}: unsupported link scheme: {reference}")
        return
    path = local_path(reference)
    check(is_inside_root(path), f"{source}: relative link escapes repository root: {reference}")
    check(path.exists(), f"{source}: relative link target is missing: {reference}")


def main() -> int:
    check(README.is_file(), "README.md is missing")
    if not README.is_file():
        print("FAIL  README.md is missing")
        return 1

    text = README.read_text(encoding="utf-8")
    check(len(text.strip()) > 0, "README.md is empty")
    check(len(text) < 40_000, "README.md is unexpectedly large")

    # Images: Markdown and HTML.
    md_images = list(MD_IMAGE_RE.finditer(text))
    for match in md_images:
        validate_image(match.group(2), match.group(1), "README.md")

    for match in HTML_IMG_RE.finditer(text):
        tag = match.group(0)
        src = attr(tag, "src")
        alt = attr(tag, "alt") or ""
        if src is None:
            errors.append("README.md: <img> without src")
            continue
        validate_image(src, alt, "README.md")

    # Links: Markdown and HTML anchors.
    for match in MD_LINK_RE.finditer(text):
        validate_link(match.group(2), "README.md")
    for match in HTML_A_RE.finditer(text):
        href = attr(match.group(0), "href")
        if href:
            validate_link(href, "README.md")

    # Catch URLs that sit inside nested Markdown constructs (for example an
    # image wrapped in a link), where the bracket-based regexes cannot match.
    url_re = re.compile(r"https?://[^\s\)\"'<>]+")
    for match in url_re.finditer(text):
        validate_link(match.group(0), "README.md")

    # Public copy rules.
    check(not CYRILLIC_RE.search(text), "README.md contains Cyrillic text; public copy must be English")
    check(not EMAIL_RE.search(text), "README.md exposes an email address")

    heading_lines = [line for line in text.splitlines() if re.match(r"^#{1,6}\s", line)]
    for line in heading_lines:
        check(not EMOJI_RE.search(line), f"heading contains an emoji: {line.strip()}")
    check(not re.search(r"<table\b", text, re.IGNORECASE), "README.md uses a table; project layout must stay single-column")

    lower = text.lower()
    for phrase, reason in FORBIDDEN_PHRASES.items():
        pattern = re.compile(rf"(?<![\w-]){re.escape(phrase)}(?![\w-])", re.IGNORECASE)
        if pattern.search(lower):
            errors.append(f"README.md contains forbidden {reason}: {phrase}")
    if PRIVATE_REPO_RE.search(text):
        for match in PRIVATE_REPO_RE.finditer(text):
            repo = match.group(1).lower()
            if repo not in ALLOWED_OWN_REPOS:
                errors.append(
                    "README.md links to an own repository that is not approved for publication: "
                    f"{repo}"
                )

    for pattern, label in SECRET_PATTERNS:
        if pattern.search(text):
            errors.append(f"README.md may contain a {label}")

    order = ["Featured Projects", "Technical Focus", "Contact"]
    positions = [text.find(name) for name in order]
    check(all(position >= 0 for position in positions), "README.md is missing a required section")
    if all(position >= 0 for position in positions):
        check(positions == sorted(positions), "README.md sections are out of order")

    # SVG safety.
    svg_files = sorted(ASSETS.rglob("*.svg")) if ASSETS.is_dir() else []
    check(bool(svg_files), "no SVG assets found")
    for svg in svg_files:
        content = svg.read_text(encoding="utf-8", errors="replace")
        for pattern, label in SVG_FORBIDDEN:
            check(not pattern.search(content), f"{svg.relative_to(ROOT)} contains forbidden {label}")
        check(len(content) < 600_000, f"{svg.relative_to(ROOT)} is unexpectedly large")

    # Useful summary counts.
    total_images = len(md_images) + len(list(HTML_IMG_RE.finditer(text)))
    check(total_images >= 3, "expected at least three local images")
    check((ASSETS / "branding").is_dir(), "assets/branding is missing")
    check((ASSETS / "projects").is_dir(), "assets/projects is missing")

    if errors:
        print(f"Validation failed with {len(errors)} error(s):")
        for error in errors:
            print(f"  FAIL  {error}")
        return 1

    print(f"Validation passed: {checks} checks")
    print(f"  README.md: {len(text.splitlines())} lines")
    print(f"  local images: {len(md_images) + len(list(HTML_IMG_RE.finditer(text)))}")
    print(f"  SVG assets: {len(svg_files)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())