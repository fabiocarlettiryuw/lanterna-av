"""
Lanterna - sorveglianza di una o piu' cartelle (stile Clam Sentinel).

Controlla i file appena creati o modificati e li analizza con i motori di
Lanterna. Di base SEGNALA soltanto, tramite una funzione di richiamo; la
quarantena automatica e' facoltativa e va chiesta esplicitamente.

Usa watchdog, che su Windows e Linux sfrutta le notifiche native del
sistema operativo.
"""
from __future__ import annotations

import os
import threading
import time
from typing import Callable

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from .nucleo import Lanterna, Esito, Risultato
from .quarantena import Quarantena


class _Gestore(FileSystemEventHandler):
    def __init__(self, sentinella: "Sentinella"):
        self.s = sentinella

    def on_created(self, evento):
        if not evento.is_directory:
            self.s._accoda(evento.src_path)

    def on_modified(self, evento):
        if not evento.is_directory:
            self.s._accoda(evento.src_path)

    def on_moved(self, evento):
        if not evento.is_directory:
            self.s._accoda(evento.dest_path)


class Sentinella:
    """
    Sorveglia delle cartelle. Per ogni file nuovo o modificato chiama
    `avviso(risultato)` solo se l'esito e' Rilevato o Sospetto.

    quarantena_auto=True sposta subito quei file (reversibile). Di base False.
    """

    def __init__(self, lanterna: Lanterna, avviso: Callable[[Risultato], None],
                 quarantena_dir: str = "quarantena", quarantena_auto: bool = False,
                 attesa: float = 1.0):
        self.lanterna = lanterna
        self.avviso = avviso
        self.quarantena_auto = quarantena_auto
        self.quarantena = Quarantena(quarantena_dir) if quarantena_auto else None
        self.attesa = attesa
        self._observer: Observer | None = None
        self._cartelle: list[str] = []
        self._visti: dict[str, float] = {}
        self._lock = threading.Lock()

    # --- avvio e arresto ---------------------------------------------
    def avvia(self, cartelle: list[str]) -> None:
        if self._observer:
            return
        self._cartelle = [os.path.abspath(c) for c in cartelle]
        obs = Observer()
        gestore = _Gestore(self)
        for c in self._cartelle:
            os.makedirs(c, exist_ok=True)
            obs.schedule(gestore, c, recursive=True)
        obs.daemon = True
        obs.start()
        self._observer = obs

    def ferma(self) -> None:
        if self._observer:
            self._observer.stop()
            self._observer.join(timeout=5)
            self._observer = None

    @property
    def attiva(self) -> bool:
        return self._observer is not None

    # --- gestione eventi ---------------------------------------------
    def _accoda(self, percorso: str) -> None:
        # evita di rianalizzare lo stesso file piu' volte in pochi istanti
        now = time.time()
        with self._lock:
            ultimo = self._visti.get(percorso, 0)
            if now - ultimo < self.attesa:
                return
            self._visti[percorso] = now
        threading.Thread(target=self._analizza, args=(percorso,), daemon=True).start()

    def _analizza(self, percorso: str) -> None:
        # aspetta che il file finisca di essere scritto (dimensione stabile)
        if not self._stabile(percorso):
            return
        if self._dentro_quarantena(percorso):
            return
        r = self.lanterna.analizza(percorso)
        if r.esito in (Esito.RILEVATO, Esito.SOSPETTO):
            if self.quarantena_auto and self.quarantena:
                try:
                    motivo = ", ".join(f"{x.motore}:{x.nome}" for x in r.riscontri)
                    self.quarantena.metti(r.percorso, r.sha256, motivo)
                except OSError:
                    pass
            try:
                self.avviso(r)
            except Exception:
                pass

    def _dentro_quarantena(self, percorso: str) -> bool:
        if not self.quarantena:
            return False
        q = os.path.abspath(self.quarantena.cartella)
        return os.path.abspath(percorso).startswith(q)

    @staticmethod
    def _stabile(percorso: str, tentativi: int = 10, pausa: float = 0.3) -> bool:
        ultimo = -1
        for _ in range(tentativi):
            try:
                dim = os.path.getsize(percorso)
            except OSError:
                return False
            if dim == ultimo:
                return True
            ultimo = dim
            time.sleep(pausa)
        return True
