# SPDX-License-Identifier: AGPL-3.0-only
"""Weist offensichtlich schwache Passwörter ab (ASVS V6.2.4, V6.2.11, V6.2.12).

Offline, ohne externen Dienst: eine eingebettete Liste häufiger Passwörter, dazu projektbezogene
Wörter und einfache Muster (reine Ziffern, kurze Wiederholung). Die Mindestlänge prüft der Aufrufer.
"""
import re

# Häufige Passwörter und verbreitete Muster (klein geschrieben). Kurze werden ohnehin durch die
# Mindestlänge ausgeschlossen; die Liste fängt zusätzlich lange, aber vorhersehbare Varianten ab.
_COMMON = frozenset("""
123456 123456789 12345678 1234567890 123456789012 12345678901234 1234567890123456
password passwort password1 password12 password123 password1234 passwordpassword passw0rd
qwerty qwertyuiop qwerty123 qwerty12345 qwertyuiop123 qwertzuiop 1q2w3e4r5t6y 1qaz2wsx3edc
admin admin123 administrator letmein welcome welcome123 iloveyou monkey dragon sunshine
princess football baseball superman batman master secret changeme change123 default
abc123 abcd1234 abcabcabcabc aaaaaaaaaaaa 000000000000 111111111111 asdfghjkl asdfghjkl123
zaq12wsx trustno1 whatever starwars computer internet samsung google michael jordan
rustdesk rustdesk123 controlpanel remotedesktop
""".split())

# Produkt-/Projektnamen und Tastaturfolgen als Teilzeichenkette. Generische Wörter wie "password"
# stehen nur in _COMMON (ganzer Wert), damit eine sonst starke Passphrase nicht daran scheitert.
_WORDS = ("rustdesk", "controlpanel", "remotedesktop", "qwert", "qwertz", "asdfgh", "zxcvb")


def _repeated(pw: str) -> bool:
    """True, wenn das Passwort eine kurze Folge ist, die sich einfach wiederholt (z. B. abcabcabc)."""
    for size in range(1, len(pw) // 2 + 1):
        if len(pw) % size == 0 and pw[:size] * (len(pw) // size) == pw:
            return True
    return False


def weak_password(pw: str, *context: str) -> bool:
    low = pw.lower()
    if low in _COMMON or pw.isdigit() or _repeated(pw):
        return True
    words = set(_WORDS)
    for item in context:  # projektbezogene Wörter, z. B. Domain und Benutzername
        words |= {w for w in re.split(r"[^a-z0-9]+", item.lower()) if len(w) >= 4}
    return any(w and w in low for w in words)
