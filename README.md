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


*Leggi questa pagina in [italiano](README.it.md).*

**Free, open-source** malware scanner for **Windows 11 and Linux**, with a simple
interface. It combines two open-source engines — **ClamAV** (known signatures) and
**YARA** (suspicious-behavior rules) — explains why a file was flagged, and leaves
the decision to you.

Lanterna works **alongside** Microsoft Defender, it does not replace it. Commercial
products detect more; this is a second opinion, with no ads, no telemetry, no account.

> Created by **Fabio C.**
> Independent project, not affiliated with or endorsed by the ClamAV project.

**Also on SourceForge:** <https://sourceforge.net/projects/lanterna-av/>

## Purpose

Combine complementary open-source engines — ClamAV (known malware) and YARA (suspicious patterns) — with real-time folder watch and quarantine, for a **basic but solid** protection of Windows and Linux systems: meant to sit alongside your main antivirus and stay entirely local.

## How it works

1. **ClamAV** looks for known threats, including inside archives and documents.
2. **YARA** applies public rules and your own.
3. Lanterna merges the results into three verdicts:
   - **Detected** — known threat (ClamAV)
   - **Suspicious** — YARA only: review it, may also hit legitimate software
   - **No findings** — not "safe": no scanner can guarantee that
4. It writes a **report** in Markdown and JSON with each file's **SHA-256**.

By default it **only reports**. **Quarantine** moves files (never deletes them) and
is a separate, explicit step; restoring is always possible.


## Graphical interface

```bash
python -m lanterna gui --regole regole
```

Pick a folder or file, press **Scansiona**, and in the list Detected files are
red and Suspicious ones orange. Select the ones to isolate and press the
quarantine button.

## Try it

![Lanterna with two harmless test files](docs/schermata.png)

**Linux** (Debian, Ubuntu and derivatives):

```bash
sudo apt install git python3-venv python3-tk clamav
git clone https://github.com/fabiocarlettiryuw/lanterna-av.git
cd lanterna-av
python3 -m venv --system-site-packages .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python avvia_gui.py
```

**Windows 11:** install Python from python.org with *Add Python to PATH*, unpack the
release zip and run this in its folder:

```
pip install -r requirements.txt
python avvia_gui.py
```

You need Python 3.10 or later. **ClamAV** is optional but recommended: without it, only
the YARA engine runs. The bundled YARA rule is a harmless test, so get the real rules
first from the menu *Aggiornamenti*. The interface is in Italian for now.

## Usage (CLI)

```bash
python -m lanterna scansiona <path> --regole regole
python -m lanterna scansiona <path> --regole regole --quarantena
python -m lanterna quarantena-elenco
python -m lanterna ripristina <id>
```

## YARA rules

The `regole/` folder ships only a harmless test rule. For real use, drop in a
curated pack such as **YARA Forge** (*core* tier). Each pack has its own license.

## Status

Version 0.3.5: core, CLI, redesigned GUI and real-time folder watch. ClamAV now
scans the whole folder in a single pass (much faster). Next: right-click menu
entry and a portable Windows `.exe`.


## Real-time folder watch

```bash
python -m lanterna sorveglia ~/Downloads --regole regole
python -m lanterna sorveglia ~/Downloads --regole regole --quarantena-auto
```
The GUI has the same feature with a Start/Stop toggle.

## Windows executable

Lanterna runs as a single `.exe` on Windows 11. Build it on Windows with
PyInstaller: see **BUILD-WINDOWS.md** (or run `build-windows.bat`).
Output: `dist\Lanterna.exe`, with the shield icon.

## License

Copyright (C) 2026 Fabio Carletti (Ryuw). GPL-2.0-or-later: you can use version 2 of the
license, whose text is in `LICENSE`, or any later version. Compatible with ClamAV.
