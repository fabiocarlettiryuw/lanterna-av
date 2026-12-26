"""
Aggiornamento manuale delle definizioni:
  - ClamAV: tramite freshclam
  - YARA:  scarica il pacchetto 'core' di YARA Forge e lo mette fra le regole

Le funzioni restituiscono (ok: bool, messaggio: str) e sono pensate per girare
in un thread a parte (non toccano l'interfaccia).
"""
from __future__ import annotations

import io
import os
import shutil
import subprocess
import urllib.request
import zipfile

YARA_FORGE = ("https://github.com/YARAHQ/yara-forge/releases/latest/download/"
              "yara-forge-rules-{ruleset}.zip")


def aggiorna_clamav() -> tuple[bool, str]:
    cmd = shutil.which("freshclam")
    if not cmd:
        return False, "freshclam non trovato. Installa ClamAV (sudo apt install clamav)."
    try:
        esito = subprocess.run([cmd], capture_output=True, text=True, timeout=600)
    except subprocess.TimeoutExpired:
        return False, "Aggiornamento ClamAV interrotto: tempo scaduto."
    uscita = (esito.stdout + "\n" + esito.stderr).strip()
    if esito.returncode == 0:
        coda = "\n".join(uscita.splitlines()[-6:])
        return True, "Firme ClamAV aggiornate.\n\n" + coda
    # cause tipiche: database di proprieta' dell'utente 'clamav' -> servono privilegi
    if "ERROR" in uscita and ("perm" in uscita.lower() or "denied" in uscita.lower()
                              or "lock" in uscita.lower() or "clamd.conf" not in uscita):
        return False, ("Aggiornamento ClamAV non riuscito senza privilegi.\n\n"
                       "Apri un terminale sul computer e lancia:\n  sudo freshclam\n\n"
                       "(Di solito il servizio clamav-freshclam aggiorna le firme da solo.)\n\n"
                       + "\n".join(uscita.splitlines()[-4:]))
    return False, "Aggiornamento ClamAV non riuscito:\n\n" + "\n".join(uscita.splitlines()[-6:])


def aggiorna_yara(cartella_regole: str, ruleset: str = "core") -> tuple[bool, str]:
    os.makedirs(cartella_regole, exist_ok=True)
    url = YARA_FORGE.format(ruleset=ruleset)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Lanterna"})
        with urllib.request.urlopen(req, timeout=120) as r:
            dati = r.read()
    except Exception as e:
        return False, (f"Download delle regole YARA non riuscito:\n{e}\n\n"
                       "Controlla la connessione a internet.")
    try:
        estratti = []
        with zipfile.ZipFile(io.BytesIO(dati)) as z:
            for nome in z.namelist():
                if nome.lower().endswith((".yar", ".yara")):
                    dest = os.path.join(cartella_regole, "yara-forge-" + os.path.basename(nome))
                    with z.open(nome) as src, open(dest, "wb") as out:
                        out.write(src.read())
                    estratti.append(dest)
    except zipfile.BadZipFile:
        return False, "Il file scaricato non e' un archivio valido."
    if not estratti:
        return False, "Nessuna regola trovata nell'archivio YARA Forge."

    # verifica che le regole siano compatibili con il motore YARA-X
    try:
        from .nucleo import MotoreYara
        motore = MotoreYara.da_cartella(cartella_regole)
        compatibili = motore.disponibile
    except Exception:
        compatibili = False

    msg = (f"Regole YARA aggiornate: {len(estratti)} file scaricati da YARA Forge "
           f"(pacchetto '{ruleset}') nella cartella '{cartella_regole}'.\n"
           "Saranno usate alla prossima scansione.")
    if not compatibili:
        msg += ("\n\nNota: alcune regole potrebbero non essere compatibili con il "
                "motore YARA-X e venire ignorate.")
    return True, msg
