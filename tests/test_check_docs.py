import subprocess
import sys
from pathlib import Path

import pytest

from tools.check_docs import READMES, SECTIONS, check


SCRIPT = Path(__file__).resolve().parents[1] / "tools/check_docs.py"
REVIEWED_PAIRS = (
    "architecture-mobile", "architecture-ru-mobile", "brand/logo",
    "banners/readme-es", "architecture-es", "architecture-es-mobile",
    "banners/readme-pt-br", "architecture-pt-br", "architecture-pt-br-mobile",
)


def write(root, name, text):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture
def repo(tmp_path):
    for language, name in enumerate(READMES):
        write(tmp_path, name, "\n".join(f"## {pair[language]}\n" for pair in SECTIONS))
    for stem in ("banners/readme", "banners/readme-ru", "architecture", "architecture-ru", *REVIEWED_PAIRS):
        for theme in ("light", "dark"):
            write(tmp_path, f"docs/assets/{stem}-{theme}.svg",
                  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 12 3"/>')
    write(tmp_path, "docs/index.md", "# Overview\n\n[Install](install.md#setup)\n")
    write(tmp_path, "docs/install.md", "# Set up { #setup }\n")
    return tmp_path


def test_source_links_in_readmes_and_docs(repo):
    write(repo, "docs/file (1).png", "fixture")
    readme = repo / "README.md"
    readme.write_text(readme.read_text(encoding="utf-8") + """
<a href="README.ru.md#%D0%B1%D1%8B%D1%81%D1%82%D1%80%D1%8B%D0%B9-%D1%81%D1%82%D0%B0%D1%80%D1%82">RU</a>
[![Alt](<docs/file (1).png> "alternative")](docs/install.md#setup)
[Published guide][guide]
[guide]: https://xpyctee.github.io/Tikra/docs/install/#setup
<picture><source srcset="https://example.test/1.svg 1x, docs/assets/architecture-dark.svg 2x">
<img src="docs/assets/architecture-light.svg?v=2"></picture>
`[ignored](missing)`
<!-- <img src="missing"> -->
~~~markdown
[ignored](missing)
~~~
""", encoding="utf-8")
    assert check(repo) == []


def test_missing_paths_anchors_and_srcset_candidates(repo):
    readme = repo / "README.ru.md"
    readme.write_text(readme.read_text(encoding="utf-8") + """
[![Alt](missing-inner.svg)](missing-outer.md)
[Other][missing-file]
[missing-file]: missing-reference.md
<img srcset="data:image/png;base64,abc 1x, missing-dark.svg 2x">
[Other language](README.md#nonexistent)
[Published docs](https://xpyctee.github.io/Tikra/docs/no-such-page/)
""", encoding="utf-8")
    write(repo, "docs/guide.md", "[Wrong anchor](install.md#wrong)\n![Missing](missing-image.png)")
    errors = check(repo)
    for url in ("missing-inner.svg", "missing-outer.md", "missing-reference.md", "missing-dark.svg",
                "README.md#nonexistent", "no-such-page/", "install.md#wrong", "missing-image.png"):
        assert any(url in error for error in errors), errors
    assert len(errors) == 8


def test_real_rendered_ids_and_url_context(repo):
    site = repo / "_site"
    write(repo, "docs/install.md", '# Fixture\n<img src="../assets/architecture-dark.svg">\n')
    write(site, "index.html", '<a href="install/#custom">Guide</a><a href="/Tikra/#deploy">Landing</a>')
    page = write(site, "install/index.html", '<h1 id="custom">Setup</h1><a href="#custom">Same page</a>'
                 '<img src="../assets/architecture-dark.svg">')
    write(site, "assets/architecture-dark.svg", "fixture")
    assert check(repo, site) == []
    page.write_text('<h1 id="wrong">Setup</h1><source srcset="assets/architecture-dark.svg">', encoding="utf-8")
    errors = check(repo, site)
    assert any("missing anchor" in error and "install/#custom" in error for error in errors)
    assert any("missing target" in error and "architecture-dark.svg" in error for error in errors)


def test_matching_sections_and_asset_pairs(repo):
    path = repo / "README.ru.md"
    path.write_text(path.read_text(encoding="utf-8").replace("## Совместимость", "## Другое"), encoding="utf-8")
    (repo / "docs/assets/banners/readme-ru-dark.svg").unlink()
    write(repo, "docs/assets/architecture-ru-light.svg", "<svg>")
    write(repo, "docs/assets/architecture-dark.svg", '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 3 12"/>')
    errors = check(repo)
    assert any("matching level-2 sections" in error for error in errors)
    assert any("readme-ru-dark.svg" in error and "invalid SVG" in error for error in errors)
    assert any("architecture-ru-light.svg" in error and "invalid SVG" in error for error in errors)
    assert any("matching viewBox" in error for error in errors)


@pytest.mark.parametrize("stem", REVIEWED_PAIRS)
def test_required_light_dark_pair(repo, stem):
    light, dark = f"{stem}-light.svg", f"{stem}-dark.svg"
    path = repo / "docs/assets" / dark
    path.unlink()
    errors = check(repo)
    assert any(dark in error and "invalid SVG" in error for error in errors), errors

    path.write_text('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 3 12"/>', encoding="utf-8")
    assert check(repo) == [f"{light} and {dark} must have matching viewBox values"]


@pytest.mark.parametrize(("paths", "missing"), [
    (b"README.md\0", ["README.ru.md", "README.es.md", "README.pt-BR.md"]),
    (b"README.md\0README.ru.md\0", ["README.es.md", "README.pt-BR.md"]),
    (b"README.md\0README.ru.md\0README.es.md\0README.pt-BR.md\0", []),
    (b"README.ru.md\0", []),
    (b"file\nREADME.md\0::error::not an annotation\0", []),
])
def test_translation_warning_is_nonblocking_and_static(repo, paths, missing):
    result = subprocess.run([sys.executable, "-B", str(SCRIPT), "--warn-readme-diff"],
                            cwd=repo, input=paths, capture_output=True, check=True)
    assert result.stderr == b""
    warnings = result.stdout.decode().splitlines()
    assert len(warnings) == len(missing)
    for warning, name in zip(warnings, missing):
        assert warning.startswith(f"::warning file={name}::")


def test_cli_exit_codes(repo):
    args = [sys.executable, "-B", str(SCRIPT), "--root", str(repo)]
    result = subprocess.run(args, cwd=repo, capture_output=True)
    assert result.returncode == 0, result.stderr

    write(repo, "docs/guide.md", "<a href='install.md#wrong'>wrong</a>")
    result = subprocess.run(args, cwd=repo, capture_output=True)
    assert result.returncode == 1
    assert b"'docs/guide.md': 'missing anchor' for 'install.md#wrong'" in result.stderr
