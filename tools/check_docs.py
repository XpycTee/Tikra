"""Check Tikra documentation locally without network access or extra packages."""

import argparse
from collections import Counter
from collections.abc import Iterator
from html import unescape
from html.parser import HTMLParser
import os
from pathlib import Path
import re
import sys
import unicodedata
from urllib.parse import unquote, urljoin, urlsplit
from xml.etree import ElementTree as ET


READMES = ("README.md", "README.ru.md", "README.es.md", "README.pt-BR.md")
SECTIONS = (
    ("Features", "Возможности", "Funciones", "Recursos"),
    ("Architecture", "Архитектура", "Arquitectura", "Arquitetura"),
    ("Quick start", "Быстрый старт", "Inicio rápido", "Início rápido"),
    ("Compatibility", "Совместимость", "Compatibilidad", "Compatibilidade"),
    ("Documentation", "Документация", "Documentación", "Documentação"),
    ("Development", "Разработка", "Desarrollo", "Desenvolvimento"),
    ("Contributing", "Участие в проекте", "Cómo contribuir", "Como contribuir"),
    ("Security", "Безопасность", "Seguridad", "Segurança"),
    ("Support", "Поддержка", "Apoyo al proyecto", "Apoie o projeto"),
    ("License", "Лицензия", "Licencia", "Licença"),
)
ASSET_PAIRS = ("brand/logo",) + tuple(
    stem
    for suffix in ("", "-ru", "-es", "-pt-br")
    for stem in (f"banners/readme{suffix}", f"architecture{suffix}", f"architecture{suffix}-mobile")
)
PAGES_HOST = "xpyctee.github.io"
PAGES_PREFIX = "/Tikra/docs/"

DESTINATION = r"(<[^>\n]*>|(?:\\.|\([^()\s]*\)|[^\s()<>\\])+|(?=\)))"
REFERENCE = re.compile(r"(?m)^ {0,3}\[([^\[\]\n]+)\]:[ \t]*" + DESTINATION)
# Look ahead without consuming the label so a linked image exposes both URLs.
LINK = re.compile(
    r"(?<!\\)\[(?=((?:[^\[\]\\]|\\.|\[[^\[\]]*\])*)\]"
    r"(?:\(\s*" + DESTINATION + r"(?=[\s)])|\[([^\]\n]*)\])?)"
)
INLINE_CODE = re.compile(r"(?<![\\`])(`+)(?!`).*?(?<!`)\1(?!`)", re.S)


def srcset_urls(value: str) -> Iterator[str]:
    # A URL token can contain a comma (e.g. data:); a trailing comma or the
    # comma after a width/density descriptor separates candidates.
    while value := value.lstrip(" ,\t\n\r\f"):
        candidate, *rest = value.split(maxsplit=1)
        value = rest[0] if rest else ""
        yield candidate.rstrip(",")
        if not candidate.endswith(","):
            _, _, value = value.partition(",")


class HTML(HTMLParser):
    def __init__(self, text: str):
        super().__init__()
        self.anchors = set()
        self.links = []
        self.feed(text)
        self.close()

    def handle_starttag(self, tag, attrs):
        for key, value in attrs:
            if not value:
                continue
            if key == "id" or (tag == "a" and key == "name"):
                self.anchors.add(value)
            if key in {"href", "src"}:
                self.links.append(value)
            if key == "srcset" and tag in {"img", "source"}:
                self.links.extend(srcset_urls(value))


def blank(match: re.Match[str]) -> str:
    return re.sub(r"[^\n]", " ", match[0])


def without_blocks(text: str) -> str:
    text = re.sub(r"\A---[ \t]*\n.*?\n---[ \t]*(?:\n|\Z)", blank, text, count=1, flags=re.S)
    text = re.sub(r"<!--.*?(?:-->|\Z)", blank, text, flags=re.S)
    fence = None
    lines = []
    for line in text.splitlines():
        marker = re.match(r"\s*(`{3,}|~{3,})(.*)", line)
        if fence:
            if marker and marker[1][0] == fence[0] and len(marker[1]) >= len(fence) and not marker[2].strip():
                fence = None
        elif marker:
            fence = marker[1]
        else:
            lines.append(line)
            continue
        lines.append("")
    return "\n".join(lines)


def markdown(text: str, *, mkdocs: bool = False) -> tuple[HTML, list[str]]:
    text = without_blocks(text)
    body = INLINE_CODE.sub(blank, text)
    page = HTML(body)

    def ref(label):
        return " ".join(label.casefold().split())

    def destination(url):
        return unescape(re.sub(r"\\([^\w\s])", r"\1", url.removeprefix("<").removesuffix(">")))

    definitions = {}
    for match in REFERENCE.finditer(body):
        definitions.setdefault(ref(match[1]), destination(match[2]))
    for match in LINK.finditer(REFERENCE.sub(blank, body)):
        label, url, reference = match.groups()
        if url is not None:
            page.links.append(destination(url))
        elif (key := ref(reference or label)) in definitions:
            page.links.append(definitions[key])

    sections = []
    used = set()
    counts = Counter()
    previous = ""
    for line in text.splitlines():
        heading = re.match(r"^ {0,3}(#{1,6})[ \t]+(.+?)\s*$", line)
        if heading:
            level, title = len(heading[1]), re.sub(r"\s+#+$", "", heading[2])
        elif previous.strip() and re.fullmatch(r" {0,3}(=+|-+)[ \t]*", line):
            level, title = (1 if line.strip().startswith("=") else 2), previous.strip()
        else:
            previous = line
            continue
        previous = ""
        explicit = re.search(r"\s+\{[^}]*#([^\s}]+)[^}]*\}$", title) if mkdocs else None
        if explicit:
            page.anchors.add(explicit[1])
            title = title[:explicit.start()]
        title = unescape(re.sub(r"<[^>]*>", "", re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", title)))
        title = re.sub(r"(`+|\*{1,3}|_{1,3}|~~)(?=\S)(.+?)(?<=\S)\1", r"\2", title)
        if level == 2:
            sections.append(title)
        if explicit:
            used.add(explicit[1])
            continue
        if mkdocs:
            tidy = unicodedata.normalize("NFKD", title).encode("ascii", "ignore").decode()
            base = re.sub(r"[-\s]+", "-", re.sub(r"[^\w\s-]", "", tidy).strip().lower())
        else:
            base = "".join("-" if char == " " else char for char in title.lower()
                           if char in " -_" or unicodedata.category(char)[0] in "LMN")
        slug = base
        while slug in used or not slug:
            counts[base] += 1
            slug = f"{base}{'_' if mkdocs else '-'}{counts[base]}"
        page.anchors.add(slug)
        used.add(slug)
    return page, sections


def site_file(path: str) -> Path:
    if not path or path.endswith("/") or not Path(path).suffix:
        return Path(path) / "index.html"
    return Path(path)


def rendered_path(path: Path) -> Path:
    if path.name.lower() in {"index.md", "readme.md"}:
        return path.with_name("index.html")
    return path.with_suffix("") / "index.html"


def check(root: Path, site: Path | None = None) -> list[str]:
    root = root.resolve()
    docs = root / "docs"
    site = site.resolve() if site else None
    errors = []
    cache = {}

    def load(path: Path) -> tuple[HTML, list[str]]:
        if path not in cache:
            text = path.read_text(encoding="utf-8")
            cache[path] = (markdown(text, mkdocs=path.is_relative_to(docs))
                           if path.suffix.lower() == ".md" else (HTML(text), []))
        return cache[path]

    def check_link(source: Path, url: str, *, published: bool = False) -> None:
        try:
            parts = urlsplit(url.strip())
            own_host = parts.netloc.lower() == PAGES_HOST and parts.scheme in {"", "http", "https"}
            if (parts.scheme or parts.netloc) and not own_host:
                return
            path, anchor = unquote(parts.path), unquote(parts.fragment)
            if path == PAGES_PREFIX.rstrip("/"):
                path += "/"
            if path.startswith(PAGES_PREFIX):
                relative = path.removeprefix(PAGES_PREFIX)
            elif own_host or path.startswith("/Tikra/"):
                return  # The landing site and other deployments are out of scope.
            elif published:
                source_url = PAGES_PREFIX + source.relative_to(site).as_posix()
                resolved = unquote(urlsplit(urljoin(source_url, parts.path)).path)
                if not resolved.startswith(PAGES_PREFIX):
                    raise ValueError("target escapes the published docs URL")
                relative = resolved.removeprefix(PAGES_PREFIX)
            else:
                relative = None

            if relative is not None and site:
                base, target = site, site / relative
                if not target.is_file() or relative.endswith("/"):
                    target = site / site_file(relative)
            elif relative is not None:
                base, target = docs, docs / relative
                if not target.is_file():
                    candidate = docs / site_file(relative)
                    target = candidate.with_suffix(".md")
                    if not target.is_file() and candidate.name == "index.html" and relative.strip("/"):
                        target = candidate.parent.with_suffix(".md")
            else:
                base = root
                if not path:
                    target = source
                else:
                    target = root / path.lstrip("/") if path.startswith("/") else source.parent / path
            if not target.resolve().is_relative_to(base):
                raise ValueError("target escapes the documentation root")
            target = Path(os.path.abspath(target))
            if not target.exists():
                raise ValueError("missing target")
            if anchor and target.is_file():
                suffix = target.suffix.lower()
                if suffix in {".md", ".html", ".htm"}:
                    if site and target.is_relative_to(docs) and suffix == ".md":
                        target = site / rendered_path(target.relative_to(docs))
                        if not target.resolve().is_relative_to(site):
                            raise ValueError("target escapes the documentation root")
                    if anchor not in load(target)[0].anchors:
                        raise ValueError("missing anchor")
        except (OSError, ValueError) as exc:
            label = source.relative_to(site if published else root).as_posix()
            errors.append(f"{label!r}: {str(exc)!r} for {url!r}")

    pages = [root / name for name in READMES]
    pages.extend(sorted(docs.rglob("*.md")))
    for source in pages:
        if not source.resolve().is_relative_to(root):
            errors.append(f"{source.name!r}: Markdown file escapes the repository")
            continue
        try:
            page, sections = load(source)
        except (OSError, ValueError) as exc:
            errors.append(f"{source.relative_to(root).as_posix()!r}: {str(exc)!r}")
            continue
        if source.name in READMES and source.parent == root:
            expected = [pair[READMES.index(source.name)] for pair in SECTIONS]
            if sections != expected:
                errors.append(f"{source.name}: expected matching level-2 sections {expected!r}; found {sections!r}")
        # MkDocs rewrites Markdown links but leaves raw HTML URLs untouched.
        # For a build, check docs in their final URL context instead.
        if not site or not source.is_relative_to(docs):
            for link in dict.fromkeys(page.links):
                check_link(source, link)

    if site:
        built_pages = sorted(site.rglob("*.html"))
        if not built_pages:
            errors.append("No built HTML pages found")
        for built in built_pages:
            try:
                if not built.resolve().is_relative_to(site):
                    raise ValueError("HTML file escapes the site directory")
                page, _ = load(built)
            except (OSError, ValueError) as exc:
                errors.append(f"Could not read built page {built.relative_to(site).as_posix()!r}: {str(exc)!r}")
                continue
            for link in dict.fromkeys(page.links):
                check_link(built, link, published=True)

    assets = docs / "assets"
    pairs = [(f"{stem}-light.svg", f"{stem}-dark.svg") for stem in ASSET_PAIRS]
    svg_files = set(assets.rglob("*.svg")) | {assets / name for pair in pairs for name in pair}
    sizes = {}
    for path in sorted(svg_files):
        try:
            if not path.resolve().is_relative_to(root):
                raise ValueError("SVG escapes the repository")
            svg = ET.parse(path).getroot()
            if svg.tag != "{http://www.w3.org/2000/svg}svg":
                raise ValueError("expected an SVG document root")
            sizes[path.relative_to(assets).as_posix()] = svg.get("viewBox", "").replace(",", " ").split()
        except (OSError, ValueError, ET.ParseError) as exc:
            errors.append(f"{path.relative_to(root).as_posix()!r}: invalid SVG: {str(exc)!r}")
    for light, dark in pairs:
        if light in sizes and dark in sizes and sizes[light] != sizes[dark]:
            errors.append(f"{light} and {dark} must have matching viewBox values")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--site-dir", type=Path, help="Verify anchors and local URLs in a strict MkDocs build")
    parser.add_argument("--warn-readme-diff", action="store_true", help="Read NUL-delimited git diff paths from stdin")
    args = parser.parse_args()
    if args.warn_readme_diff:
        paths = sys.stdin.buffer.read().split(b"\0")
        if b"README.md" in paths:
            for name in READMES[1:]:
                if name.encode() not in paths:
                    print(f"::warning file={name}::README.md changed without {name}; "
                          "check whether the translation needs an update.")
        return 0
    errors = check(args.root, args.site_dir)
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
