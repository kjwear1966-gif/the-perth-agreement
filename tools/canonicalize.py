"""Canonical bytes for public-record items.

Rules (stable, so a later check can be repeated):

* UTF-8, NFC, newline = LF, file ends with a single newline.
* No trailing spaces on a line.
* JSON: keys sorted, indent two spaces, ensure_ascii False.
* HTML pages: the public prose is taken from the article (or a named
  section), turned into plain text, then normalised as above. Navigation,
  scripts, language bars and footers are left out, because those change
  without the record itself changing.
"""
from __future__ import annotations

import json
import re
import unicodedata
from html import unescape

from bs4 import BeautifulSoup


def normalise_text(text: str) -> bytes:
    text = unicodedata.normalize("NFC", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = [line.rstrip(" \t") for line in text.split("\n")]
    # collapse more than two blank lines
    out: list[str] = []
    blank = 0
    for line in lines:
        if line == "":
            blank += 1
            if blank <= 2:
                out.append(line)
        else:
            blank = 0
            out.append(line)
    body = "\n".join(out).strip() + "\n"
    return body.encode("utf-8")


def dumps_json(obj) -> bytes:
    return normalise_text(json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True))


def _plain_blocks(soup) -> str:
    for tag in soup(["script", "style", "button", "nav", "footer", "header"]):
        tag.decompose()
    # turn some block tags into newlines before getting text
    for tag in soup.find_all(["p", "h1", "h2", "h3", "h4", "li", "br", "div", "tr"]):
        tag.append("\n")
    text = soup.get_text("\n")
    text = unescape(text)
    text = re.sub(r"[ \t]+\n", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def html_article(html: str) -> bytes:
    soup = BeautifulSoup(html, "html.parser")
    article = soup.find("article") or soup.find("main") or soup
    return normalise_text(_plain_blocks(article))


def html_section(html: str, selector: str) -> bytes:
    soup = BeautifulSoup(html, "html.parser")
    node = soup.select_one(selector)
    if node is None:
        raise ValueError(f"section not found: {selector}")
    return normalise_text(_plain_blocks(node))
