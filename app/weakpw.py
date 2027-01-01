# SPDX-License-Identifier: AGPL-3.0-only
"""Weist leicht zu erratende Passwörter ab (ASVS 5.0 V6.2.4 und V6.2.11).

Offline, ohne externen Dienst. weakpw.txt enthält häufige Passwörter aus Datenlecks als gekürzte
Hashes. Dazu kommen Wörter aus dem Umfeld und einfache Muster. Die Mindestlänge prüft der Aufrufer.
install.sh prüft das erste Admin-Passwort mit denselben Regeln (weak_password), beides gleich halten.
"""
import hashlib
import re
from pathlib import Path

COMMON = frozenset(line for line in Path(__file__).with_suffix(".txt").read_text("utf-8").split("\n")
                   if line and line[0] != "#")
# Produktnamen und Tastaturfolgen, auch als Teil eines Passworts
WORDS = ("rustdesk", "controlpanel", "remotedesktop", "qwert", "asdfgh", "zxcvb")


def common(word: str) -> bool:
    return hashlib.sha256(word.encode("utf-8", "replace")).hexdigest()[:12] in COMMON


def weak_password(pw: str, *context: str) -> bool:
    low = pw.lower()
    # Nur Ziffern, oder eine Folge, die sich bloss wiederholt (abcabcabcabc)
    if re.fullmatch("[0-9]+", low) or low in (low + low)[1:-1]:
        return True
    # Häufig als Ganzes, oder ein häufiges Wort mit Ziffern und Zeichen darum (welcome12345)
    if common(low) or common(re.sub("^[^a-z]+|[^a-z]+$", "", low)):
        return True
    words = set(WORDS)
    for item in context:  # Domain und Benutzername
        words |= {w for w in re.split("[^a-z0-9]+", item.lower()) if len(w) >= 4}
    return any(w in low for w in words)
