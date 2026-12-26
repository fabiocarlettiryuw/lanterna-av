#!/usr/bin/env python3
"""
Avvio dell'interfaccia grafica di Lanterna.

Funziona sia lanciato da Python sia come eseguibile PyInstaller (.exe):
trova le regole YARA e scrive report/quarantena accanto all'eseguibile.
"""
import os
import sys


def _cartella_regole() -> str:
    base = os.path.dirname(sys.executable) if getattr(sys, "frozen", False) else os.getcwd()
    # 1) una cartella 'regole' accanto all'eseguibile: l'utente puo' metterci le sue
    locale = os.path.join(base, "regole")
    try:
        if os.path.isdir(locale) and any(n.endswith((".yar", ".yara")) for n in os.listdir(locale)):
            return locale
    except OSError:
        pass
    # 2) le regole d'esempio incluse nel pacchetto
    mei = getattr(sys, "_MEIPASS", None)
    if mei:
        incl = os.path.join(mei, "regole")
        if os.path.isdir(incl):
            return incl
    return locale


def main() -> None:
    # da eseguibile: lavora nella cartella dell'.exe (report/quarantena finiscono li')
    if getattr(sys, "frozen", False):
        try:
            os.chdir(os.path.dirname(sys.executable))
        except OSError:
            pass
    from lanterna.interfaccia import avvia
    avvia(cartella_regole=_cartella_regole())


if __name__ == "__main__":
    main()
