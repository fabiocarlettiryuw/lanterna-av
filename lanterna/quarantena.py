"""
Quarantena di Lanterna.

Non cancella mai: sposta il file in una cartella protetta e tiene una
scheda per poterlo rimettere al suo posto. Lo spostamento avviene solo
quando l'utente lo chiede.
"""
from __future__ import annotations

import json
import os
import shutil
import time
from dataclasses import dataclass


@dataclass
class VoceQuarantena:
    id: str
    origine: str
    sha256: str
    motivo: str
    data: str


class Quarantena:
    def __init__(self, cartella: str):
        self.cartella = cartella
        self.file_dir = os.path.join(cartella, "file")
        self.indice = os.path.join(cartella, "indice.json")
        os.makedirs(self.file_dir, exist_ok=True)

    def _carica(self) -> list[dict]:
        if not os.path.exists(self.indice):
            return []
        try:
            with open(self.indice, "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, json.JSONDecodeError):
            return []

    def _salva(self, voci: list[dict]) -> None:
        with open(self.indice, "w", encoding="utf-8") as f:
            json.dump(voci, f, indent=2, ensure_ascii=False)

    def elenco(self) -> list[VoceQuarantena]:
        return [VoceQuarantena(**v) for v in self._carica()]

    def metti(self, percorso: str, sha256: str, motivo: str) -> VoceQuarantena:
        ident = f"{int(time.time()*1000):x}"
        destinazione = os.path.join(self.file_dir, ident)
        shutil.move(percorso, destinazione)
        voce = VoceQuarantena(
            id=ident, origine=os.path.abspath(percorso), sha256=sha256,
            motivo=motivo, data=time.strftime("%Y-%m-%d %H:%M:%S"),
        )
        voci = self._carica()
        voci.append(vars(voce))
        self._salva(voci)
        return voce

    def ripristina(self, ident: str) -> str:
        voci = self._carica()
        for v in voci:
            if v["id"] == ident:
                sorgente = os.path.join(self.file_dir, ident)
                if not os.path.exists(sorgente):
                    raise FileNotFoundError("file non piu' presente in quarantena")
                os.makedirs(os.path.dirname(v["origine"]), exist_ok=True)
                shutil.move(sorgente, v["origine"])
                voci.remove(v)
                self._salva(voci)
                return v["origine"]
        raise KeyError(ident)
