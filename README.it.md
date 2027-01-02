# Lanterna

```
      .---.         __                __                       
     /_____\       / /   ____ _____  / /____  _________  ____ _
     |() ()|      / /   / __ `/ __ \/ __/ _ \/ ___/ __ \/ __ `/
     | \_/ |     / /___/ /_/ / / / / /_/  __/ /  / / / / /_/ / 
     |_____|    /_____/\__,_/_/ /_/\__/\___/_/  /_/ /_/\__,_/  
     /#####\                                                   
    '-------'   
```


*Read this page in [English](README.md).*

Scanner anti-malware **gratuito e open source** per **Windows 11 e Linux**, con
interfaccia semplice. Unisce due motori open source — **ClamAV** (firme note) e
**YARA** (regole di comportamento sospetto) — spiega perché un file è stato
segnalato e lascia a te la decisione.

Lanterna **affianca** Microsoft Defender, non lo sostituisce. I prodotti
commerciali rilevano di più: questo è un secondo parere, senza pubblicità,
telemetria o account.

> Ideato da **Fabio C.**
> Progetto indipendente, non affiliato né approvato dal progetto ClamAV.

**Anche su SourceForge:** <https://sourceforge.net/projects/lanterna-av/>

## Scopo

Unire motori open source complementari — ClamAV (malware noto) e YARA (pattern sospetti) — con sorveglianza in tempo reale e quarantena, per una protezione **basica ma valida** dei sistemi Windows e Linux: pensata per affiancare l'antivirus principale e restare interamente locale.

## Come funziona

1. **ClamAV** cerca le minacce note, anche dentro archivi e documenti.
2. **YARA** applica le regole pubbliche e le tue.
3. Lanterna unisce i risultati in tre esiti:
   - **Rilevato** — minaccia nota (ClamAV)
   - **Sospetto** — solo YARA: da valutare, può colpire anche software legittimo
   - **Nessun riscontro** — non significa "sicuro": nessuno scanner lo garantisce
4. Scrive un **report** in Markdown e JSON con lo **SHA-256** di ogni file.

Di base **segnala soltanto**. La **quarantena** sposta i file (senza cancellarli)
ed è un passo separato, chiesto esplicitamente; il ripristino è sempre possibile.


## Interfaccia grafica

```bash
python -m lanterna gui --regole regole
```

Scegli una cartella o un file, premi **Scansiona**, e nella lista i file
Rilevati sono in rosso e i Sospetti in arancione. Seleziona quelli da isolare
e premi **Quarantena selezionati**.

## Provarla

![Lanterna con due file di prova innocui](docs/schermata.png)

**Linux** (Debian, Ubuntu e derivate):

```bash
sudo apt install git python3-venv python3-tk clamav
git clone https://github.com/fabiocarlettiryuw/lanterna-av.git
cd lanterna-av
python3 -m venv --system-site-packages .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python avvia_gui.py
```

**Windows 11:** installa Python da python.org spuntando *Add Python to PATH*, scompatta lo
zip della versione e lancia nella sua cartella:

```
pip install -r requirements.txt
python avvia_gui.py
```

Serve Python 3.10 o successivo. **ClamAV** è facoltativo ma consigliato: senza, funziona
il solo motore YARA. La regola YARA inclusa è una prova innocua: prima di usarla sul serio
scarica quelle vere dal menu *Aggiornamenti*.

## Uso (riga di comando)

```bash
# analizza una cartella (solo segnalazione)
python -m lanterna scansiona ~/Download --regole regole

# analizza e metti in quarantena i file trovati (chiede conferma)
python -m lanterna scansiona ~/Download --regole regole --quarantena

# elenco e ripristino
python -m lanterna quarantena-elenco
python -m lanterna ripristina <id>
```

## Regole YARA

La cartella `regole/` contiene solo un esempio innocuo per il collaudo. Per l'uso
vero scarica un pacchetto curato, ad esempio **YARA Forge** (livello *core*), e
mettilo lì. Ogni raccolta ha la sua licenza: controllala prima di ridistribuirla.

Sui PC di chi lavora in sicurezza, YARA segnalerà strumenti legittimi (Metasploit,
hydra e simili): è previsto un elenco di eccezioni basato su hash.

## Stato

Versione 0.3.5: nucleo, riga di comando, interfaccia grafica ridisegnata e
sorveglianza in tempo reale. ClamAV ora analizza l'intera cartella in una sola
passata (molto piu' veloce). In arrivo: voce nel menu col tasto destro e
pacchetto `.exe` portatile per Windows.


## Sorveglianza in tempo reale

Controlla una cartella (es. Download) e segnala i file appena arrivano.

```bash
python -m lanterna sorveglia ~/Download --regole regole
# con quarantena automatica (di base solo avviso):
python -m lanterna sorveglia ~/Download --regole regole --quarantena-auto
```

Nell'interfaccia grafica trovi la stessa funzione con l'interruttore
**Avvia/Ferma sorveglianza**.

## Eseguibile per Windows

Lanterna gira come eseguibile unico `.exe` su Windows 11. Il pacchetto si
costruisce su Windows con PyInstaller: vedi **BUILD-WINDOWS.md** (o lancia
`build-windows.bat`). Risultato: `dist\Lanterna.exe`, con icona scudo.

## Licenza

Copyright (C) 2026 Fabio Carletti (Ryuw). GPL-2.0-or-later: puoi usare la versione 2 della
licenza, il cui testo è in `LICENSE`, o una successiva. Compatibile con ClamAV.
