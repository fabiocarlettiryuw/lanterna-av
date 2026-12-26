"""
Lanterna - nucleo di scansione.

Unisce due motori open source:
  - ClamAV (comando clamscan/clamdscan) per le firme note
  - YARA-X per le regole di comportamento sospetto

Non modifica nulla da solo: produce un verdetto per ogni file.
La quarantena e' un passo separato, chiesto esplicitamente.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable


class Esito(Enum):
    """Esito di un file. L'ordine conta: piu' alto = piu' grave."""
    PULITO = 0        # nessun motore ha trovato nulla (non garantisce l'assenza di minacce)
    ERRORE = 1        # file non leggibile o motore in errore
    SOSPETTO = 2      # solo YARA ha trovato una corrispondenza: da valutare
    RILEVATO = 3      # ClamAV ha riconosciuto una minaccia nota


@dataclass
class Riscontro:
    """Cosa ha trovato un motore su un file."""
    motore: str       # "ClamAV" o "YARA"
    nome: str         # nome della firma o della regola
    dettaglio: str = ""


@dataclass
class Risultato:
    percorso: str
    esito: Esito = Esito.PULITO
    sha256: str = ""
    dimensione: int = 0
    riscontri: list[Riscontro] = field(default_factory=list)
    errore: str = ""

    @property
    def descrizione(self) -> str:
        if self.esito is Esito.RILEVATO:
            return "Rilevato (minaccia nota)"
        if self.esito is Esito.SOSPETTO:
            return "Sospetto (da valutare)"
        if self.esito is Esito.ERRORE:
            return "Errore"
        return "Nessun riscontro"


def sha256(percorso: str, blocco: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(percorso, "rb") as f:
        for pezzo in iter(lambda: f.read(blocco), b""):
            h.update(pezzo)
    return h.hexdigest()


class MotoreClam:
    """Involucro attorno a clamscan/clamdscan. Non richiede root."""

    def __init__(self, comando: str | None = None):
        self.comando = comando or self._trova()

    @staticmethod
    def _trova() -> str | None:
        for c in ("clamdscan", "clamscan"):
            if shutil.which(c):
                return c
        return None

    @property
    def disponibile(self) -> bool:
        return self.comando is not None

    # una riga di clamscan tipo:  /percorso/file: Eicar-Signature FOUND
    _riga = re.compile(r"^(?P<file>.*): (?P<nome>.+) FOUND$")

    def analizza_output(self, testo: str) -> dict[str, str]:
        """Dai log di clamscan ricava {percorso: nome_minaccia}."""
        trovati: dict[str, str] = {}
        for riga in testo.splitlines():
            m = self._riga.match(riga.strip())
            if m:
                trovati[m.group("file")] = m.group("nome")
        return trovati

    def scansiona(self, percorso: str) -> dict[str, str]:
        """Scansiona un singolo file o un'intera cartella (ricorsiva) in UNA
        sola chiamata: cosi' il database di ClamAV viene caricato una volta
        soltanto. Restituisce {percorso_assoluto: nome_minaccia}."""
        if not self.disponibile:
            raise RuntimeError("ClamAV (clamscan) non trovato sul sistema")
        # -r: ricorsivo; --no-summary: solo le righe dei file; --infected: solo gli infetti
        esito = subprocess.run(
            [self.comando, "-r", "--no-summary", "--infected", percorso],
            capture_output=True, text=True,
        )
        # clamscan: 0 = pulito, 1 = trovato qualcosa, 2 = errore
        if esito.returncode == 2:
            raise RuntimeError(esito.stderr.strip() or "errore di clamscan")
        return {os.path.abspath(k): v for k, v in self.analizza_output(esito.stdout).items()}


class MotoreYara:
    """Involucro attorno a YARA-X. Carica le regole da file .yar/.yara."""

    def __init__(self, regole=None):
        self._regole = regole

    @classmethod
    def da_cartella(cls, cartella: str) -> "MotoreYara":
        import yara_x
        sorgenti = []
        for radice, _, file in os.walk(cartella):
            for nome in file:
                if nome.endswith((".yar", ".yara")):
                    p = os.path.join(radice, nome)
                    try:
                        with open(p, "r", encoding="utf-8", errors="ignore") as f:
                            sorgenti.append(f.read())
                    except OSError:
                        continue
        if not sorgenti:
            return cls(None)
        try:
            return cls(yara_x.compile("\n".join(sorgenti)))
        except Exception:
            # un file con regole incompatibili non deve spegnere tutto YARA:
            # ricompila saltando i file che danno errore
            buoni = []
            for testo in sorgenti:
                try:
                    yara_x.compile(testo)
                    buoni.append(testo)
                except Exception:
                    continue
            if not buoni:
                return cls(None)
            try:
                return cls(yara_x.compile("\n".join(buoni)))
            except Exception:
                return cls(None)

    @classmethod
    def da_sorgente(cls, testo: str) -> "MotoreYara":
        import yara_x
        return cls(yara_x.compile(testo))

    @property
    def disponibile(self) -> bool:
        return self._regole is not None

    def scansiona(self, dati: bytes) -> list[str]:
        if not self.disponibile:
            return []
        import yara_x
        scanner = yara_x.Scanner(self._regole)
        ris = scanner.scan(dati)
        return [r.identifier for r in ris.matching_rules]


class Lanterna:
    """Mette insieme i due motori e produce un Risultato per file."""

    def __init__(self, clam: MotoreClam | None = None, yara: MotoreYara | None = None,
                 dimensione_max: int = 200 * 1024 * 1024):
        self.clam = clam or MotoreClam()
        self.yara = yara or MotoreYara()
        self.dimensione_max = dimensione_max

    def analizza(self, percorso: str, clam_nome: str | None = None,
                 usa_clam: bool = True) -> Risultato:
        """Analizza un file. Se `clam_nome` e' gia' noto (da una scansione di
        cartella), non richiama ClamAV. Con usa_clam=False salta del tutto
        ClamAV (utile quando l'ha gia' fatto chi chiama)."""
        r = Risultato(percorso=percorso)
        try:
            r.dimensione = os.path.getsize(percorso)
            r.sha256 = sha256(percorso)
        except OSError as e:
            r.esito = Esito.ERRORE
            r.errore = str(e)
            return r

        # ClamAV: nome gia' noto, oppure una chiamata sul singolo file
        if clam_nome is None and usa_clam and self.clam.disponibile:
            try:
                clam_nome = self.clam.scansiona(percorso).get(os.path.abspath(percorso))
            except RuntimeError as e:
                r.errore = str(e)
        if clam_nome:
            r.riscontri.append(Riscontro("ClamAV", clam_nome))
            r.esito = Esito.RILEVATO

        # YARA sul contenuto (solo file non enormi)
        if self.yara.disponibile and r.dimensione <= self.dimensione_max:
            try:
                with open(percorso, "rb") as f:
                    dati = f.read()
                for regola in self.yara.scansiona(dati):
                    r.riscontri.append(Riscontro("YARA", regola))
                    if r.esito is not Esito.RILEVATO:
                        r.esito = Esito.SOSPETTO
            except OSError as e:
                if not r.errore:
                    r.errore = str(e)
                    r.esito = Esito.ERRORE
        return r

    def analizza_albero(self, percorso, callback=None, escludi=None) -> list[Risultato]:
        """Scansiona un file o una cartella in modo efficiente: UNA sola
        passata di ClamAV sull'intero percorso, poi YARA e hash per ogni file.
        Se `callback` e' dato, viene chiamato con ogni Risultato appena pronto.
        `escludi`: cartelle da saltare (le proprie: regole, quarantena, report)."""
        escl = {os.path.abspath(e) for e in (escludi or []) if e}

        def da_saltare(p: str) -> bool:
            ap = os.path.abspath(p)
            return any(ap == e or ap.startswith(e + os.sep) for e in escl)

        clam_trovati: dict[str, str] = {}
        if self.clam.disponibile:
            try:
                clam_trovati = self.clam.scansiona(percorso)
            except RuntimeError:
                clam_trovati = {}

        risultati = []
        for f in self._file_sotto(percorso):
            if da_saltare(f):
                continue
            nome = clam_trovati.get(os.path.abspath(f))
            r = self.analizza(f, clam_nome=nome, usa_clam=False)
            if callback:
                callback(r)
            risultati.append(r)
        return risultati

    @staticmethod
    def _file_sotto(percorso: str):
        if os.path.isfile(percorso):
            yield percorso
            return
        for radice, _, nomi in os.walk(percorso):
            for n in nomi:
                yield os.path.join(radice, n)

    def analizza_molti(self, percorsi: Iterable[str]) -> list[Risultato]:
        return [self.analizza(p) for p in percorsi]
