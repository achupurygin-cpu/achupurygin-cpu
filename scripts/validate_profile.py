#!/usr/bin/env python3
"""Validate the public profile repository.

This is a repository hygiene check, not a full security audit. SVG files are
parsed as XML and checked structurally; public text files are scanned with
conservative heuristics for obvious secrets and unapproved own-repository
links. It cannot prove that a file is free of every possible risk.
"""

from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from base64 import b64decode
from hashlib import sha256
from html import unescape
from pathlib import Path
from urllib.parse import unquote, urlparse

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"

ALLOWED_EXTERNAL_HOSTS = {
    "github.com",
    "t.me",
    "chromewebstore.google.com",
    "amurmedtour.ru",
}

# Approved image services do not become approved link destinations. The
# current README uses checked-in generator outputs, including its animation.
ALLOWED_IMAGE_SOURCES = {("readme-typing-svg.demolab.com", "/")}
DECORATIVE_IMAGES = {"assets/community/footer.svg", "assets/community/footer-waving.svg"}

# Only the profile repository itself is approved for public own-repo links.
# Add a repository here only after it has been approved for publication.
ALLOWED_OWN_REPOS = {"achupurygin-cpu"}

TEXT_SUFFIXES = {
    ".md",
    ".svg",
    ".py",
    ".yml",
    ".yaml",
    ".txt",
    ".json",
    ".html",
    ".css",
}
SKIP_DIRS = {
    ".git",
    "_work",
    "node_modules",
    "venv",
    ".venv",
    "__pycache__",
    "test-results",
}
IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".svg", ".avif"}
MAX_IMAGE_BYTES = 2 * 1024 * 1024
MAX_SVG_BYTES = 1_000_000

# Shields serializes its stock brand marks as embedded SVG <image>s.
# Review new logo bytes before updating these pins; all other data URLs fail.
SHIELDS_LOGO_DIGESTS = {
    "assets/community/chrome-store.svg": "b7de79dc95fd3c2d609c47294de225c2ae8f32b8008396dd4f845c335b6b02cb",
    "assets/community/github.svg": "09e8e8015b71b09dbb164eb3792a6c88f380cfb72261eeab1ccc1648505343da",
    "assets/community/telegram.svg": "a2fae1f69c2339c320534ea7265db6063bba4d6e3a238a252b3cf61ef7003088",
}
SVG_IMAGE_TAG = "{http://www.w3.org/2000/svg}image"
SVG_IMAGE_HREFS = {"href", "{http://www.w3.org/1999/xlink}href"}
SVG_DATA_PREFIX = "data:image/svg+xml;base64,"

FORBIDDEN_SVG_TAGS = {
    "script",
    "foreignobject",
    "iframe",
    "object",
    "embed",
    "handler",
    "listener",
}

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
OWN_REPO_RE = re.compile(
    r"github\.com/achupurygin-cpu/([A-Za-z0-9_.-]+)",
    re.IGNORECASE,
)
PROTOCOL_RELATIVE_RE = re.compile(
    r"(?<!:)//(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?:/[^\s\"'<>)]*)?"
)
EXTERNAL_REF_RE = re.compile(r"^(?:[A-Za-z][A-Za-z0-9+.-]*:|//)")

MD_IMAGE_RE = re.compile(r"!\[([^\]]*)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
HTML_IMG_RE = re.compile(r"<img\b[^>]*>", re.IGNORECASE)
MD_LINK_RE = re.compile(
    r'(?<!!)\[(!\[[^\]]*\]\([^)\n]+\)|[^\]]*)\]\(([^)\s]+)(?:\s+"[^"]*")?\)'
)
HTML_A_RE = re.compile(r"<a\b[^>]*>", re.IGNORECASE)
URL_RE = re.compile(r"(?:https?:)?//[^\s\)\"'<>]+")
STYLE_URL_RE = re.compile(r"url\(([^)]+)\)", re.IGNORECASE)


def local_name(name: str) -> str:
    return name.rsplit("}", 1)[-1].lower()


def is_external(reference: str) -> bool:
    return bool(EXTERNAL_REF_RE.match(reference.strip()))


def relative(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root)).replace("\\", "/")
    except ValueError:
        return str(path)


def attr(tag: str, name: str) -> str | None:
    match = re.search(rf"\s{name}\s*=\s*(?:\"([^\"]*)\"|'([^']*)')", tag, re.IGNORECASE)
    if not match:
        return None
    return match.group(1) if match.group(1) is not None else match.group(2)


def check_own_repo(reference: str, source: str) -> list[str]:
    errors = []
    for match in OWN_REPO_RE.finditer(unquote(unescape(reference))):
        repo = match.group(1).lower()
        if repo not in ALLOWED_OWN_REPOS:
            errors.append(
                f"{source}: own repository is not approved for publication: {repo}"
            )
    return errors


def check_external(url: str, source: str) -> list[str]:
    try:
        parsed = urlparse(url)
    except ValueError:
        return [f"{source}: invalid external URL"]
    errors = []
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_EXTERNAL_HOSTS:
        errors.append(f"{source}: external host is not approved: {url}")
    if parsed.username is not None or parsed.password is not None:
        errors.append(f"{source}: URL contains credentials")
    errors.extend(check_own_repo(url, source))
    return errors


def validate_reference(
    reference: str,
    source: str,
    root: Path,
) -> list[str]:
    """Validate one link or image reference."""
    ref = unescape(reference).strip()
    if not ref:
        return [f"{source}: empty reference"]
    if ref.startswith("#"):
        return []
    if ref.startswith("//"):
        return check_external("https:" + ref, source)

    try:
        parsed = urlparse(ref)
    except ValueError:
        return [f"{source}: invalid link URL"]
    if parsed.scheme in ("http", "https"):
        return check_external(ref, source)
    if parsed.scheme:
        return [f"{source}: unsupported link scheme: {ref}"]

    clean = ref.split("#", 1)[0].split("?", 1)[0]
    target = (root / clean).resolve()
    errors = []
    try:
        target.relative_to(root.resolve())
    except ValueError:
        errors.append(f"{source}: relative reference escapes the repository: {ref}")
        return errors
    if not target.exists():
        errors.append(f"{source}: relative reference is missing: {ref}")
    return errors


def validate_image(
    reference: str,
    alt: str | None,
    source: str,
    root: Path,
    *,
    width: int | None = None,
) -> list[str]:
    errors = []
    ref = unescape(reference).strip()
    if not ref:
        return [f"{source}: image without a source"]
    if is_external(ref):
        if not ref.startswith("https://"):
            return [f"{source}: external image must use HTTPS"]
        try:
            url = urlparse(ref)
            approved = (url.hostname, url.path) in ALLOWED_IMAGE_SOURCES
            canonical_host = url.netloc == url.hostname
        except ValueError:
            return [f"{source}: invalid external image URL"]
        if not approved or not canonical_host or url.params or url.fragment:
            return [f"{source}: external image source is not approved"]
        if not alt or not alt.strip():
            errors.append(f"{source}: external image needs alt text")
        return errors + check_own_repo(ref, source)

    clean = ref.split("#", 1)[0].split("?", 1)[0]
    path = (root / clean).resolve()
    try:
        rel = path.relative_to(root.resolve()).as_posix()
    except ValueError:
        return [f"{source}: image escapes the repository: {ref}"]
    if not path.is_file():
        return [f"{source}: image does not exist: {ref}"]
    if path.suffix.lower() not in IMAGE_SUFFIXES:
        errors.append(f"{source}: unsupported image format: {ref}")
    if path.stat().st_size > MAX_IMAGE_BYTES:
        errors.append(f"{source}: image exceeds 2 MB: {ref}")

    if alt is None:
        errors.append(f"{source}: image is missing an alt attribute: {ref}")
    elif not alt.strip():
        # Explicit empty alt is valid for small decorative marks and icons.
        decorative = width is not None and width <= 32
        decorative = decorative or rel in DECORATIVE_IMAGES or "/marks/" in f"/{rel}" or "/icons/" in f"/{rel}"
        if not decorative:
            errors.append(f"{source}: content image needs alt text: {ref}")
    return errors


def is_pinned_shields_logo(source: str, tag: str, name: str, ref: str) -> bool:
    digest = SHIELDS_LOGO_DIGESTS.get(source)
    if not digest or tag != SVG_IMAGE_TAG or name not in SVG_IMAGE_HREFS:
        return False
    if not ref.startswith(SVG_DATA_PREFIX) or len(ref) > 2048:
        return False
    try:
        logo = b64decode(ref[len(SVG_DATA_PREFIX):], validate=True)
    except ValueError:
        return False
    return sha256(logo).hexdigest() == digest


def validate_svg_file(path: Path, root: Path) -> list[str]:
    source = relative(path, root)
    errors: list[str] = []
    try:
        tree = ET.parse(path)
    except ET.ParseError as exc:
        return [f"{source}: invalid XML: {exc}"]

    element = tree.getroot()
    if local_name(element.tag) != "svg":
        errors.append(f"{source}: root element is not <svg>")
    if path.stat().st_size > MAX_SVG_BYTES:
        errors.append(f"{source}: SVG exceeds 1 MB")

    for node in element.iter():
        tag = local_name(node.tag)
        if tag in FORBIDDEN_SVG_TAGS:
            errors.append(f"{source}: forbidden SVG element <{tag}>")

        if tag == "style":
            style_text = "".join(node.itertext())
            if "@import" in style_text.lower():
                errors.append(f"{source}: CSS @import is not allowed in SVG")
            for ref in STYLE_URL_RE.findall(style_text):
                if not ref.strip().strip("'\"").startswith("#"):
                    errors.append(f"{source}: external CSS URL in SVG: {ref.strip()}")

        for name, value in node.attrib.items():
            attribute = local_name(name)
            if attribute.startswith("on") and len(attribute) > 2:
                errors.append(f"{source}: event handler attribute is not allowed: {attribute}")
            if attribute in {"href", "src"} or attribute.endswith("href"):
                ref = value.strip()
                if ref and not ref.startswith("#"):
                    if ref.lower().startswith("data:"):
                        if not is_pinned_shields_logo(source, node.tag, name, ref):
                            errors.append(f"{source}: unapproved embedded SVG logo")
                    else:
                        errors.append(f"{source}: external reference in SVG: {ref}")
            if "url(" in value.lower():
                for ref in STYLE_URL_RE.findall(value):
                    if not ref.strip().strip("'\"").startswith("#"):
                        errors.append(f"{source}: external paint/reference URL in SVG: {ref.strip()}")
    return errors


def scan_text_file(path: Path, root: Path) -> list[str]:
    source = relative(path, root)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [f"{source}: cannot read file: {exc}"]

    errors: list[str] = []
    for pattern, label in SECRET_PATTERNS:
        if pattern.search(text):
            errors.append(f"{source}: possible {label}")
    if EMAIL_RE.search(text):
        errors.append(f"{source}: possible email address")
    errors.extend(check_own_repo(text, source))
    if PROTOCOL_RELATIVE_RE.search(text):
        errors.append(f"{source}: protocol-relative URL found")
    return errors


def validate_readme(readme: Path, root: Path) -> list[str]:
    if not readme.is_file():
        return ["README.md is missing"]
    text = readme.read_text(encoding="utf-8")
    errors: list[str] = []

    if not text.strip():
        return ["README.md is empty"]
    if CYRILLIC_RE.search(text):
        errors.append("README.md: public copy must be English (Cyrillic found)")
    if EMAIL_RE.search(text):
        errors.append("README.md: email addresses are not allowed")

    headings = [line for line in text.splitlines() if re.match(r"^#{1,6}\s", line)]
    for line in headings:
        if EMOJI_RE.search(line):
            errors.append(f"README.md: heading contains an emoji: {line.strip()}")
    if re.search(r"<table\b", text, re.IGNORECASE):
        errors.append("README.md: tables are not used for the project layout")

    order = ["## About Me", "## Featured Projects", "## Tech Stack"]
    normal_headings = [line.rstrip() for line in headings]
    positions = [normal_headings.index(name) if name in normal_headings else -1 for name in order]
    if any(position < 0 for position in positions):
        errors.append("README.md: a required section is missing")
    elif positions != sorted(positions):
        errors.append("README.md: required sections are out of order")

    image_urls = []
    for match in MD_IMAGE_RE.finditer(text):
        alt = match.group(1)
        image_urls.append(match.span(2))
        errors.extend(
            validate_image(match.group(2), alt, "README.md", root)
        )

    for match in HTML_IMG_RE.finditer(text):
        tag = match.group(0)
        src = attr(tag, "src")
        alt = attr(tag, "alt")
        width_text = attr(tag, "width")
        width = None
        if width_text and width_text.endswith("%"):
            width = None
        elif width_text and width_text.isdigit():
            width = int(width_text)
        if src is None:
            errors.append("README.md: <img> without src")
            continue
        src_attr = re.search(r"\ssrc\s*=\s*([\"'])(.*?)\1", tag, re.IGNORECASE)
        if src_attr:
            start, end = src_attr.span(2)
            image_urls.append((match.start() + start, match.start() + end))
        errors.extend(validate_image(src, alt, "README.md", root, width=width))
    if re.search(r"<source\b|\ssrcset\s*=", text, re.IGNORECASE):
        errors.append("README.md: responsive image sources are not supported by this validator")

    for match in MD_LINK_RE.finditer(text):
        errors.extend(validate_reference(match.group(2), "README.md", root))
    for match in HTML_A_RE.finditer(text):
        href = attr(match.group(0), "href")
        if href:
            errors.extend(validate_reference(href, "README.md", root))
    for match in URL_RE.finditer(text):
        if not any(start <= match.start() < end for start, end in image_urls):
            errors.extend(validate_reference(match.group(0), "README.md", root))

    # Deduplicate repeated URLs in image links.
    return list(dict.fromkeys(errors))


def iter_public_files(root: Path) -> list[Path]:
    files = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        files.append(path)
    return files


def main() -> int:
    errors: list[str] = []
    errors.extend(validate_readme(README, ROOT))

    files = iter_public_files(ROOT)
    svg_files = [p for p in files if p.suffix.lower() == ".svg"]
    text_files = [p for p in files if p.suffix.lower() in TEXT_SUFFIXES]

    for path in svg_files:
        errors.extend(validate_svg_file(path, ROOT))
    for path in text_files:
        errors.extend(scan_text_file(path, ROOT))

    errors = list(dict.fromkeys(errors))
    if errors:
        print(f"Validation failed with {len(errors)} error(s):")
        for error in errors:
            print(f"  FAIL  {error}")
        return 1

    print("Validation passed")
    print(f"  public text files: {len(text_files)}")
    print(f"  SVG files: {len(svg_files)}")
    print(f"  README images: {len(MD_IMAGE_RE.findall(README.read_text(encoding='utf-8'))) + len(HTML_IMG_RE.findall(README.read_text(encoding='utf-8')))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
