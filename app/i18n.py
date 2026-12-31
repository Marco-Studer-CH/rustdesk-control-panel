# SPDX-License-Identifier: AGPL-3.0-only
"""Übersetzung: Deutsch steht im Code, en.json enthält die englischen Texte dazu.

Vorlagen werden beim Laden übersetzt: jedes Textstück zwischen Tags oder Jinja-Ausdrücken und jede
Zeichenkette in Ausdrücken und Beschriftungen, die genau so in en.json steht. {} steht für Werte.
"""
import contextvars
import json
import re
from pathlib import Path

from jinja2 import FileSystemLoader

HERE = Path(__file__).parent
EN: dict[str, str] = json.loads((HERE / "en.json").read_text("utf-8"))
PATTERNS = [(re.compile("(.*?)".join(re.escape(p) for p in key.split("{}")), re.S), value)
            for key, value in EN.items() if "{}" in key]
language: contextvars.ContextVar[str] = contextvars.ContextVar("language", default="")
default = "de"
CODE = re.compile(r"(\{%.*?%\}|\{\{.*?\}\}|<[^<>]*?(?:\{\{.*?\}\}[^<>]*?|\{%.*?%\}[^<>]*?)*>)", re.S)
QUOTED = re.compile(r'"([^"{}<>]*[^\W\d_][^"{}<>]*)"')


def current() -> str:
    return language.get() or default


def tr(text: str, lang: str | None = None) -> str:
    if (lang or current()) != "en" or not text:
        return text
    if text in EN:
        return EN[text]
    for pattern, value in PATTERNS:
        if found := pattern.fullmatch(text):
            return value.format(*(EN.get(g, g) for g in found.groups()))
    return text


def pieces(source: str):
    """Zerlegt eine Vorlage in (Text, ist_Code)."""
    for i, part in enumerate(CODE.split(source)):
        yield part, i % 2 == 1


def translate(source: str) -> str:
    out = []
    for part, code in pieces(source):
        if code:
            out.append(QUOTED.sub(lambda q: f'"{EN.get(q[1], q[1])}"', part))
            continue
        core = part.strip()
        plain = " ".join(core.split())
        out.append(part.replace(core, EN[plain]) if plain in EN else part)
    return "".join(out).replace('<html lang="de-CH">', '<html lang="en">')


class Loader(FileSystemLoader):
    def __init__(self, path, lang: str) -> None:
        super().__init__(path)
        self.lang = lang

    def get_source(self, environment, template):
        source, name, fresh = super().get_source(environment, template)
        return (translate(source) if self.lang == "en" else source), name, fresh
