"""Scrive i report di una scansione in Markdown e JSON (con SHA-256)."""
from __future__ import annotations

import json
import os
import time

from .nucleo import Esito, Risultato


def _riga(r: Risultato) -> dict:
    return {
        "percorso": r.percorso,
        "esito": r.esito.name,
        "sha256": r.sha256,
        "dimensione": r.dimensione,
        "riscontri": [{"motore": x.motore, "nome": x.nome} for x in r.riscontri],
        "errore": r.errore,
    }


def scrivi_json(risultati: list[Risultato], percorso: str) -> None:
    dati = {
        "programma": "Lanterna",
        "data": time.strftime("%Y-%m-%d %H:%M:%S"),
        "totale": len(risultati),
        "file": [_riga(r) for r in risultati],
    }
    with open(percorso, "w", encoding="utf-8") as f:
        json.dump(dati, f, indent=2, ensure_ascii=False)


def scrivi_markdown(risultati: list[Risultato], percorso: str) -> None:
    rilevati = [r for r in risultati if r.esito is Esito.RILEVATO]
    sospetti = [r for r in risultati if r.esito is Esito.SOSPETTO]
    errori = [r for r in risultati if r.esito is Esito.ERRORE]
    righe = [
        "# Report di scansione - Lanterna",
        "",
        f"Data: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        f"- File analizzati: {len(risultati)}",
        f"- Rilevati (minacce note): {len(rilevati)}",
        f"- Sospetti (da valutare): {len(sospetti)}",
        f"- Errori: {len(errori)}",
        "",
    ]
    for titolo, gruppo in (("Rilevati", rilevati), ("Sospetti", sospetti)):
        if not gruppo:
            continue
        righe += [f"## {titolo}", ""]
        for r in gruppo:
            motivi = ", ".join(f"{x.motore}:{x.nome}" for x in r.riscontri)
            righe.append(f"- `{r.percorso}`")
            righe.append(f"  - {motivi}")
            righe.append(f"  - SHA-256: `{r.sha256}`")
        righe.append("")
    righe += [
        "---",
        "«Nessun riscontro» non significa «file sicuro»: nessuno scanner "
        "puo' garantirlo. Lanterna affianca Microsoft Defender, non lo sostituisce.",
    ]
    with open(percorso, "w", encoding="utf-8") as f:
        f.write("\n".join(righe))


def scrivi(risultati: list[Risultato], cartella: str) -> tuple[str, str]:
    os.makedirs(cartella, exist_ok=True)
    stampo = time.strftime("%Y%m%d-%H%M%S")
    j = os.path.join(cartella, f"scansione-{stampo}.json")
    m = os.path.join(cartella, f"scansione-{stampo}.md")
    scrivi_json(risultati, j)
    scrivi_markdown(risultati, m)
    return j, m
