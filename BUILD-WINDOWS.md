# Creare l'eseguibile per Windows 11 (.exe)

PyInstaller crea l'`.exe` **sul sistema dove gira**: va quindi costruito su Windows
(anche in una macchina virtuale Windows 11 va bene).

## Passi

1. Installa **Python 3.11–3.13** da python.org, spuntando *"Add Python to PATH"*.
2. Copia su Windows l'intera cartella del progetto (clona il repo o copia lo zip).
3. Apri il **Prompt dei comandi** nella cartella del progetto e lancia:

   ```
   build-windows.bat
   ```

   (oppure, a mano:)

   ```
   pip install pyinstaller yara-x watchdog
   pyinstaller lanterna.spec
   ```

4. L'eseguibile è in **`dist\Lanterna.exe`** — un unico file, senza finestra console,
   con l'icona scudo.

## Note

- **ClamAV su Windows è opzionale.** Senza, Lanterna usa il solo motore YARA. Per
  attivarlo, installa ClamAV per Windows da clamav.net: l'exe cerca `clamscan` nel PATH.
- **Regole YARA.** L'exe include la regola di esempio. Per usarne altre, metti una
  cartella `regole` (con file `.yar`/`.yara`) **accanto a `Lanterna.exe`**, oppure usa
  il menù *Aggiornamenti → Aggiorna regole YARA*.
- **report/** e **quarantena/** vengono create accanto a `Lanterna.exe`.
- **SmartScreen.** Essendo un eseguibile non firmato, al primo avvio Windows può
  mostrare un avviso ("Ulteriori informazioni" → "Esegui comunque"). Una firma del
  codice costa e non è necessaria per l'uso personale; pubblica sempre l'hash SHA-256.
- Se la sorveglianza non partisse nell'exe, ricompila aggiungendo in `lanterna.spec`
  l'hidden import mancante di `watchdog` (vedi i messaggi di PyInstaller).
