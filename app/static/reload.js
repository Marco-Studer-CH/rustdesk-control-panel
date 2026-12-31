// Lädt die Seite neu, solange auf dem Server noch etwas läuft. Ist er gerade nicht erreichbar, zum
// Beispiel beim Update, wartet die Seite. Ein einfaches Neuladen würde dann auf einer Fehlerseite enden.
"use strict";
const pause = Number(document.currentScript.dataset.seconds) * 1000;
async function again() {
  try {
    const answer = await fetch(location.href, {method: "HEAD", cache: "no-store"});
    if (answer.ok) return location.reload();
  } catch { /* noch nicht erreichbar */ }
  setTimeout(again, pause);
}
setTimeout(again, pause);
