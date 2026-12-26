"""
Lanterna - riga di comando.

  python -m lanterna scansiona <percorso> [--regole CARTELLA] [--report CARTELLA]
                                          [--quarantena] [--si]
  python -m lanterna quarantena-elenco [--quarantena-dir CARTELLA]
  python -m lanterna ripristina <id>   [--quarantena-dir CARTELLA]

Di base Lanterna SEGNALA soltanto. Mette in quarantena solo con --quarantena,
e chiede conferma salvo --si.
"""
from __future__ import annotations

import argparse
import os
import sys

from .nucleo import Lanterna, MotoreClam, MotoreYara, Esito
from .quarantena import Quarantena
from . import report as _report

VERSIONE = "0.3.5"


def _file_sotto(percorso: str):
    if os.path.isfile(percorso):
        yield percorso
        return
    for radice, _, nomi in os.walk(percorso):
        for n in nomi:
            yield os.path.join(radice, n)


def _scansiona(args) -> int:
    clam = MotoreClam()
    yara = MotoreYara.da_cartella(args.regole) if args.regole else MotoreYara()
    if not clam.disponibile and not yara.disponibile:
        print("Nessun motore disponibile: installa ClamAV o indica --regole.", file=sys.stderr)
        return 2
    print(f"Motori: ClamAV={'si' if clam.disponibile else 'no'}  "
          f"YARA={'si' if yara.disponibile else 'no'}")
    L = Lanterna(clam=clam, yara=yara)
    if clam.disponibile:
        print("Scansione ClamAV della cartella in corso (carico firme una volta)…")

    def mostra(r):
        if r.esito in (Esito.RILEVATO, Esito.SOSPETTO):
            motivi = ", ".join(f"{x.motore}:{x.nome}" for x in r.riscontri)
            print(f"  [{r.esito.name}] {r.percorso}  ({motivi})")

    # una sola passata di ClamAV su tutta la cartella, poi YARA per file;
    # esclude le cartelle di Lanterna (regole/quarantena/report) per non segnalare se stessa
    escludi = [args.regole, args.quarantena_dir, args.report]
    risultati = L.analizza_albero(args.percorso, callback=mostra, escludi=escludi)

    ril = sum(r.esito is Esito.RILEVATO for r in risultati)
    sos = sum(r.esito is Esito.SOSPETTO for r in risultati)
    print(f"\nAnalizzati {len(risultati)} file. Rilevati: {ril}  Sospetti: {sos}")

    j, m = _report.scrivi(risultati, args.report)
    print(f"Report: {m}")

    da_isolare = [r for r in risultati if r.esito in (Esito.RILEVATO, Esito.SOSPETTO)]
    if args.quarantena and da_isolare:
        if not args.si:
            risp = input(f"Mettere in quarantena {len(da_isolare)} file? [s/N] ").strip().lower()
            if risp not in ("s", "si"):
                print("Annullato: nessun file spostato.")
                return 1 if ril else 0
        q = Quarantena(args.quarantena_dir)
        for r in da_isolare:
            motivo = ", ".join(f"{x.motore}:{x.nome}" for x in r.riscontri)
            try:
                v = q.metti(r.percorso, r.sha256, motivo)
                print(f"  in quarantena: {r.percorso} -> id {v.id}")
            except OSError as e:
                print(f"  impossibile isolare {r.percorso}: {e}", file=sys.stderr)
    return 1 if ril else 0


def _sorveglia(args) -> int:
    import time
    from .sorveglianza import Sentinella
    clam = MotoreClam()
    yara = MotoreYara.da_cartella(args.regole) if args.regole else MotoreYara()
    L = Lanterna(clam=clam, yara=yara)

    def avviso(r):
        motivo = ", ".join(f"{x.motore}:{x.nome}" for x in r.riscontri)
        print(f"  [{r.esito.name}] {r.percorso}  ({motivo})")

    s = Sentinella(L, avviso, quarantena_dir=args.quarantena_dir,
                   quarantena_auto=args.quarantena_auto)
    s.avvia(args.cartelle)
    azione = "avviso + quarantena automatica" if args.quarantena_auto else "solo avviso"
    print(f"Sorveglianza attiva ({azione}) su: {', '.join(args.cartelle)}")
    print("Premi Ctrl+C per fermare.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        s.ferma()
        print("\nSorveglianza fermata.")
    return 0


def _gui(args) -> int:
    from .interfaccia import avvia
    avvia(cartella_regole=args.regole)
    return 0


def _elenco(args) -> int:
    for v in Quarantena(args.quarantena_dir).elenco():
        print(f"{v.id}  {v.data}  {v.motivo}\n    {v.origine}")
    return 0


def _ripristina(args) -> int:
    dest = Quarantena(args.quarantena_dir).ripristina(args.id)
    print(f"Ripristinato: {dest}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="lanterna", description="Scanner anti-malware (ClamAV + YARA).")
    p.add_argument("--version", action="version", version=f"Lanterna {VERSIONE}")
    sub = p.add_subparsers(dest="comando", required=True)

    s = sub.add_parser("scansiona", help="analizza un file o una cartella")
    s.add_argument("percorso")
    s.add_argument("--regole", help="cartella con regole YARA (.yar/.yara)")
    s.add_argument("--report", default="report", help="cartella dei report")
    s.add_argument("--quarantena", action="store_true", help="isola i file trovati")
    s.add_argument("--quarantena-dir", default="quarantena")
    s.add_argument("--si", action="store_true", help="non chiedere conferma per la quarantena")
    s.set_defaults(fn=_scansiona)

    g = sub.add_parser("gui", help="apre l'interfaccia grafica")
    g.add_argument("--regole", help="cartella con regole YARA (.yar/.yara)")
    g.set_defaults(fn=_gui)

    v = sub.add_parser("sorveglia", help="controlla le cartelle in tempo reale")
    v.add_argument("cartelle", nargs="+", help="una o piu' cartelle da sorvegliare")
    v.add_argument("--regole", help="cartella con regole YARA (.yar/.yara)")
    v.add_argument("--quarantena-dir", default="quarantena")
    v.add_argument("--quarantena-auto", action="store_true",
                   help="metti subito in quarantena i file trovati (di base solo avviso)")
    v.set_defaults(fn=_sorveglia)

    e = sub.add_parser("quarantena-elenco", help="mostra i file in quarantena")
    e.add_argument("--quarantena-dir", default="quarantena")
    e.set_defaults(fn=_elenco)

    r = sub.add_parser("ripristina", help="rimette a posto un file dalla quarantena")
    r.add_argument("id")
    r.add_argument("--quarantena-dir", default="quarantena")
    r.set_defaults(fn=_ripristina)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
