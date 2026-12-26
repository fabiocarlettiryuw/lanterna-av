"""
Lanterna - interfaccia grafica (Tkinter).

Una finestra piu' curata: intestazione colorata, barra strumenti, lista dei
risultati con pallino colorato per l'esito, e una sezione di sorveglianza in
tempo reale con interruttore Avvia/Ferma.

La scansione e la sorveglianza girano in thread a parte per non bloccare la
finestra. Di base Lanterna SEGNALA soltanto; la quarantena e' un'azione a parte.
"""
from __future__ import annotations

import os
import queue
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .nucleo import Lanterna, MotoreClam, MotoreYara, Esito, Risultato
from .quarantena import Quarantena
from .sorveglianza import Sentinella
from . import report as _report
from . import __version__

# tavolozza
SCURO = "#1f2a44"     # intestazione
FIAMMA = "#e67e22"    # accento (la fiamma della lanterna)
SFONDO = "#f4f5f7"
TESTO = "#2c3e50"
COLORI = {
    Esito.RILEVATO: "#c0392b",
    Esito.SOSPETTO: "#d35400",
    Esito.ERRORE: "#7f8c8d",
    Esito.PULITO: "#27ae60",
}
# fasce tenui di sfondo: il testo resta scuro e leggibile
TINTE = {
    Esito.RILEVATO: "#f7d4ce",
    Esito.SOSPETTO: "#fbe3cd",
    Esito.ERRORE: "#e4e7ea",
    Esito.PULITO: "#dcf3e6",
}
PALLINI = {
    Esito.RILEVATO: "\u25cf Rilevato",
    Esito.SOSPETTO: "\u25cf Sospetto",
    Esito.ERRORE: "\u25cf Errore",
    Esito.PULITO: "\u25cf Pulito",
}


class App(tk.Tk):
    def __init__(self, cartella_regole: str | None = None):
        super().__init__()
        self.title(f"Lanterna {__version__}")
        self.geometry("880x600")
        self.minsize(720, 480)
        self.configure(bg=SFONDO)

        self.bersaglio: str | None = None
        self.cartella_regole = cartella_regole
        self.risultati: list[Risultato] = []
        self.per_percorso: dict[str, Risultato] = {}
        self.coda: queue.Queue = queue.Queue()
        self.in_corso = False
        self.sentinella: Sentinella | None = None

        self._stili()
        self._menu()
        self._intestazione()
        self._strumenti()
        self._tabella()
        self._sorveglianza()
        self._stato()

    # --- stile --------------------------------------------------------
    def _stili(self) -> None:
        s = ttk.Style(self)
        try:
            s.theme_use("clam")
        except tk.TclError:
            pass
        s.configure(".", background=SFONDO, foreground=TESTO, font=("Segoe UI", 10))
        s.configure("TFrame", background=SFONDO)
        s.configure("TLabel", background=SFONDO, foreground=TESTO)
        s.configure("Accent.TButton", background=FIAMMA, foreground="white",
                    borderwidth=0, padding=(14, 8), font=("Segoe UI", 10, "bold"))
        s.map("Accent.TButton", background=[("active", "#d35400"), ("disabled", "#d7c3b0")])
        s.configure("Tool.TButton", padding=(12, 7))
        s.configure("Treeview", rowheight=26, fieldbackground="white", background="white")
        s.configure("Treeview.Heading", font=("Segoe UI", 10, "bold"))
        s.configure("Intest.TLabel", background=SCURO, foreground="white")

    # --- intestazione -------------------------------------------------
    def _intestazione(self) -> None:
        testata = tk.Frame(self, bg=SCURO)
        testata.pack(fill="x")
        pad_nome = (16, 0)
        self._logo = None
        qui = os.path.dirname(__file__)
        candidati = [os.path.join(qui, "risorse", "logo.png")]
        mei = getattr(sys, "_MEIPASS", None)  # cartella di PyInstaller quando congelato
        if mei:
            candidati += [os.path.join(mei, "lanterna", "risorse", "logo.png"),
                          os.path.join(mei, "risorse", "logo.png")]
        for ris in candidati:
            if os.path.exists(ris):
                try:
                    self._logo = tk.PhotoImage(file=ris)
                    tk.Label(testata, image=self._logo, bg=SCURO).pack(side="left", padx=(14, 0), pady=8)
                    pad_nome = (8, 0)
                    break
                except Exception:
                    self._logo = None
        tk.Label(testata, text="Lanterna", bg=SCURO, fg="white",
                 font=("Segoe UI", 18, "bold")).pack(side="left", padx=pad_nome, pady=12)
        tk.Label(testata, text="scanner anti-malware  ·  ideato da Fabio C.",
                 bg=SCURO, fg="#aab4c8", font=("Segoe UI", 10)).pack(side="left", pady=12)
        self._pill_motori = tk.Label(testata, text="", bg=SCURO, fg="#aab4c8",
                                     font=("Segoe UI", 9))
        self._pill_motori.pack(side="right", padx=16)

    # --- barra strumenti ---------------------------------------------
    def _strumenti(self) -> None:
        barra = ttk.Frame(self, padding=(12, 10))
        barra.pack(fill="x")
        ttk.Button(barra, text="Scegli cartella…", style="Tool.TButton",
                   command=self._scegli_cartella).pack(side="left")
        ttk.Button(barra, text="Scegli file…", style="Tool.TButton",
                   command=self._scegli_file).pack(side="left", padx=6)
        self.btn_scan = ttk.Button(barra, text="Scansiona", style="Accent.TButton",
                                   command=self._avvia, state="disabled")
        self.btn_scan.pack(side="left", padx=6)
        self.btn_quar = ttk.Button(barra, text="Quarantena selezionati", style="Tool.TButton",
                                   command=self._quarantena, state="disabled")
        self.btn_quar.pack(side="left", padx=6)

        self.lbl_bersaglio = ttk.Label(self, text="Nessun elemento scelto",
                                       padding=(14, 0), foreground="#5b6b7f")
        self.lbl_bersaglio.pack(fill="x")

    # --- tabella risultati -------------------------------------------
    def _tabella(self) -> None:
        cornice = ttk.Frame(self, padding=(12, 6))
        cornice.pack(fill="both", expand=True)
        col = ("esito", "percorso", "motivo")
        self.tabella = ttk.Treeview(cornice, columns=col, show="headings", selectmode="extended")
        for c, testo, largh in (("esito", "Esito", 120), ("percorso", "File", 470),
                                ("motivo", "Motivo", 250)):
            self.tabella.heading(c, text=testo)
            self.tabella.column(c, width=largh, anchor="w")
        for esito, tinta in TINTE.items():
            self.tabella.tag_configure(esito.name, background=tinta, foreground=TESTO)
        barra = ttk.Scrollbar(cornice, orient="vertical", command=self.tabella.yview)
        self.tabella.configure(yscrollcommand=barra.set)
        self.tabella.pack(side="left", fill="both", expand=True)
        barra.pack(side="right", fill="y")

    # --- sezione sorveglianza ----------------------------------------
    def _sorveglianza(self) -> None:
        cornice = ttk.Frame(self, padding=(12, 6))
        cornice.pack(fill="x")
        ttk.Label(cornice, text="Sorveglianza:", font=("Segoe UI", 10, "bold")).pack(side="left")
        predef = os.path.join(os.path.expanduser("~"), "Downloads")
        self.var_cartella = tk.StringVar(value=predef if os.path.isdir(predef) else os.path.expanduser("~"))
        ttk.Entry(cornice, textvariable=self.var_cartella, width=46).pack(side="left", padx=6)
        ttk.Button(cornice, text="…", width=3, command=self._scegli_sorveglianza).pack(side="left")
        self.var_auto = tk.BooleanVar(value=False)
        self.chk_auto = tk.Checkbutton(
            cornice, text="  Quarantena automatica  ", variable=self.var_auto,
            indicatoron=False, font=("Segoe UI", 10, "bold"),
            bg="#e9edf1", activebackground="#dfe3e8", selectcolor="#fbe3cd",
            relief="raised", bd=2, padx=12, pady=7, cursor="hand2",
        )
        self.chk_auto.pack(side="left", padx=10)
        self.btn_sorv = ttk.Button(cornice, text="Avvia sorveglianza", command=self._toggle_sorv)
        self.btn_sorv.pack(side="right")

    # --- barra di stato ----------------------------------------------
    def _stato(self) -> None:
        sotto = tk.Frame(self, bg="#e9edf1")
        sotto.pack(fill="x")
        self.barra_prog = ttk.Progressbar(sotto, mode="indeterminate")
        self.barra_prog.pack(side="left", fill="x", expand=True, padx=12, pady=6)
        self.lbl_stato = tk.Label(sotto, text="Pronto", bg="#e9edf1", fg="#5b6b7f")
        self.lbl_stato.pack(side="right", padx=12)
        self._aggiorna_motori()

    def _aggiorna_motori(self) -> None:
        clam = MotoreClam().disponibile
        yara = bool(self.cartella_regole) and os.path.isdir(self.cartella_regole)
        self._pill_motori.config(text=f"ClamAV {'on' if clam else 'off'}  ·  "
                                      f"YARA {'on' if yara else 'off'}")

    # --- scelta bersaglio --------------------------------------------
    def _scegli_cartella(self) -> None:
        d = filedialog.askdirectory()
        if d:
            self._imposta_bersaglio(d)

    def _scegli_file(self) -> None:
        f = filedialog.askopenfilename()
        if f:
            self._imposta_bersaglio(f)

    def _imposta_bersaglio(self, percorso: str) -> None:
        self.bersaglio = percorso
        self.lbl_bersaglio.config(text=f"Da analizzare:  {percorso}")
        self.btn_scan.config(state="normal")

    def _scegli_sorveglianza(self) -> None:
        d = filedialog.askdirectory()
        if d:
            self.var_cartella.set(d)

    # --- scansione (in thread) ---------------------------------------
    def _avvia(self) -> None:
        if self.in_corso or not self.bersaglio:
            return
        self.in_corso = True
        self.risultati = []
        self.per_percorso = {}
        self.tabella.delete(*self.tabella.get_children())
        self.btn_scan.config(state="disabled")
        self.btn_quar.config(state="disabled")
        self.barra_prog.start(12)
        self.lbl_stato.config(text="Scansione in corso…")
        threading.Thread(target=self._lavora, daemon=True).start()
        self.after(100, self._svuota_coda)

    def _lavora(self) -> None:
        try:
            yara = MotoreYara.da_cartella(self.cartella_regole) if self.cartella_regole else MotoreYara()
            L = Lanterna(clam=MotoreClam(), yara=yara)
            # una sola passata di ClamAV su tutta la cartella, poi YARA per file;
            # esclude le cartelle di Lanterna per non segnalare se stessa
            escludi = [self.cartella_regole, "quarantena", "report"]
            L.analizza_albero(self.bersaglio, callback=lambda r: self.coda.put(("file", r)),
                              escludi=escludi)
            self.coda.put(("fine", None))
        except Exception as e:
            self.coda.put(("errore", str(e)))

    @staticmethod
    def _file(percorso: str):
        if os.path.isfile(percorso):
            yield percorso
            return
        for radice, _, nomi in os.walk(percorso):
            for n in nomi:
                yield os.path.join(radice, n)

    def _svuota_coda(self) -> None:
        try:
            while True:
                tipo, dato = self.coda.get_nowait()
                if tipo == "file":
                    self._conta(dato)
                elif tipo == "avviso":
                    self._mostra(dato, live=True)
                elif tipo == "errore":
                    self._termina()
                    messagebox.showerror("Lanterna", f"Errore durante la scansione:\n{dato}")
                    return
                elif tipo == "fine":
                    self._termina()
        except queue.Empty:
            pass
        self.after(150, self._svuota_coda)   # resta attivo anche per gli avvisi di sorveglianza

    def _conta(self, r: Risultato) -> None:
        self.risultati.append(r)
        if r.esito in (Esito.RILEVATO, Esito.SOSPETTO, Esito.ERRORE):
            self._mostra(r)

    def _mostra(self, r: Risultato, live: bool = False) -> None:
        self.per_percorso[r.percorso] = r
        motivo = ", ".join(f"{x.motore}:{x.nome}" for x in r.riscontri) or r.errore
        if live:
            motivo = "[sorveglianza] " + motivo
        tag = (r.esito.name,)
        if self.tabella.exists(r.percorso):
            self.tabella.item(r.percorso, values=(PALLINI[r.esito], r.percorso, motivo), tags=tag)
        else:
            self.tabella.insert("", "end", iid=r.percorso,
                                values=(PALLINI[r.esito], r.percorso, motivo), tags=tag)
        if live:
            self.tabella.see(r.percorso)
            self.btn_quar.config(state="normal")

    def _termina(self) -> None:
        self.in_corso = False
        self.barra_prog.stop()
        self.btn_scan.config(state="normal")
        ril = sum(x.esito is Esito.RILEVATO for x in self.risultati)
        sos = sum(x.esito is Esito.SOSPETTO for x in self.risultati)
        self.lbl_stato.config(text=f"Fatto: {len(self.risultati)} file  ·  {ril} rilevati  ·  {sos} sospetti")
        if ril or sos:
            self.btn_quar.config(state="normal")
        try:
            _, m = _report.scrivi(self.risultati, "report")
            self.lbl_bersaglio.config(text=f"Report salvato:  {m}")
        except OSError:
            pass

    # --- sorveglianza -------------------------------------------------
    def _toggle_sorv(self) -> None:
        if self.sentinella and self.sentinella.attiva:
            self.sentinella.ferma()
            self.sentinella = None
            self.btn_sorv.config(text="Avvia sorveglianza")
            self.lbl_stato.config(text="Sorveglianza fermata")
            return
        cartella = self.var_cartella.get()
        if not cartella:
            return
        yara = MotoreYara.da_cartella(self.cartella_regole) if self.cartella_regole else MotoreYara()
        L = Lanterna(clam=MotoreClam(), yara=yara)
        self.sentinella = Sentinella(
            L, lambda r: self.coda.put(("avviso", r)),
            quarantena_auto=self.var_auto.get(),
        )
        self.sentinella.avvia([cartella])
        azione = "avviso + quarantena auto" if self.var_auto.get() else "solo avviso"
        self.btn_sorv.config(text="Ferma sorveglianza")
        self.lbl_stato.config(text=f"Sorveglianza attiva su {cartella}  ({azione})")

    # --- quarantena ---------------------------------------------------
    def _quarantena(self) -> None:
        scelti = list(self.tabella.selection())
        if not scelti:
            messagebox.showinfo("Lanterna", "Seleziona nella lista i file da mettere in quarantena.")
            return
        if not messagebox.askyesno("Lanterna",
                                   f"Mettere in quarantena {len(scelti)} file?\n"
                                   "Verranno spostati, non cancellati, e potrai ripristinarli."):
            return
        q = Quarantena("quarantena")
        isolati = 0
        for p in scelti:
            r = self.per_percorso.get(p)
            if not r:
                continue
            motivo = ", ".join(f"{x.motore}:{x.nome}" for x in r.riscontri)
            try:
                q.metti(r.percorso, r.sha256, motivo)
                self.tabella.delete(p)
                isolati += 1
            except OSError as e:
                messagebox.showerror("Lanterna", f"Impossibile isolare:\n{r.percorso}\n{e}")
        self.lbl_stato.config(text=f"In quarantena: {isolati} file (cartella 'quarantena')")

    # --- menu, priorita' e guida -------------------------------------
    def _menu(self) -> None:
        barra = tk.Menu(self)
        proc = tk.Menu(barra, tearoff=0)
        proc.add_command(label="Priorita' alta (piu' veloce)", command=lambda: self._priorita(-10))
        proc.add_command(label="Priorita' normale", command=lambda: self._priorita(0))
        proc.add_command(label="Priorita' bassa (meno CPU)", command=lambda: self._priorita(10))
        barra.add_cascade(label="Processo", menu=proc)

        agg = tk.Menu(barra, tearoff=0)
        agg.add_command(label="Aggiorna firme ClamAV", command=self._aggiorna_clamav)
        agg.add_command(label="Aggiorna regole YARA (YARA Forge)", command=self._aggiorna_yara)
        barra.add_cascade(label="Aggiornamenti", menu=agg)

        aiuto = tk.Menu(barra, tearoff=0)
        aiuto.add_command(label="Guida / Come funziona", command=self._manuale)
        aiuto.add_command(label="Informazioni", command=self._info)
        barra.add_cascade(label="Aiuto", menu=aiuto)
        self.config(menu=barra)

    def _aggiorna_clamav(self) -> None:
        from .aggiornamenti import aggiorna_clamav
        self._esegui_aggiornamento(aggiorna_clamav, "Aggiornamento firme ClamAV")

    def _aggiorna_yara(self) -> None:
        from .aggiornamenti import aggiorna_yara
        cartella = self.cartella_regole or "regole"
        self._esegui_aggiornamento(lambda: aggiorna_yara(cartella), "Aggiornamento regole YARA")

    def _esegui_aggiornamento(self, funzione, titolo: str) -> None:
        self.lbl_stato.config(text=f"{titolo} in corso… (puo' richiedere un minuto)")
        self.barra_prog.start(12)

        def lavora():
            try:
                ok, msg = funzione()
            except Exception as e:
                ok, msg = False, str(e)
            self.after(0, lambda: self._fine_aggiornamento(ok, msg, titolo))

        threading.Thread(target=lavora, daemon=True).start()

    def _fine_aggiornamento(self, ok: bool, msg: str, titolo: str) -> None:
        self.barra_prog.stop()
        self.lbl_stato.config(text=f"{titolo}: {'completato' if ok else 'non riuscito'}")
        (messagebox.showinfo if ok else messagebox.showwarning)("Lanterna", msg)

    def _priorita(self, valore: int) -> None:
        if os.name != "posix" or not hasattr(os, "setpriority"):
            messagebox.showinfo("Lanterna", "La priorita' si puo' cambiare solo su Linux/Unix.")
            return
        try:
            os.setpriority(os.PRIO_PROCESS, 0, valore)
            nome = {-10: "alta", 0: "normale", 10: "bassa"}.get(valore, str(valore))
            self.lbl_stato.config(text=f"Priorita' del processo: {nome} (nice {valore})")
        except PermissionError:
            messagebox.showwarning(
                "Lanterna",
                "Per ALZARE la priorita' servono i privilegi di amministratore.\n\n"
                "Avvia Lanterna cosi':\n  sudo .venv/bin/python -m lanterna gui\n\n"
                "Abbassarla (meno CPU) funziona sempre.")
        except OSError as e:
            messagebox.showerror("Lanterna", f"Impossibile cambiare priorita':\n{e}")

    def _manuale(self) -> None:
        testo = (
            "LANTERNA — come funziona\n"
            "ideato da Fabio C.\n"
            "========================================\n\n"
            "Lanterna e' uno scanner anti-malware gratuito e open source per "
            "Windows e Linux. Affianca l'antivirus di sistema (es. Microsoft "
            "Defender), NON lo sostituisce: i prodotti commerciali rilevano di piu'.\n\n"
            "I DUE MOTORI\n"
            "  YARA-X non è un antivirus nel senso tradizionale. È un motore di\n"
            "  regole che permette di creare descrizioni testuali (regole) per\n"
            "  identificare file o processi che corrispondono a determinati pattern.\n\n"
            "  ClamAV è un toolkit antivirus progettato per identificare malware\n"
            "  noto attraverso un vasto database di firme. È particolarmente adatto\n"
            "  per la scansione di massa di file e allegati email. La sua forza sta\n"
            "  nella capacità di estrarre e analizzare automaticamente un'ampia\n"
            "  varietà di formati di archivio e documenti (ZIP, RAR, PDF, documenti\n"
            "  Office, ecc.), rendendolo uno strumento «chiavi in mano» per il\n"
            "  rilevamento di base.\n\n"
            "TRE ESITI\n"
            "  - Rilevato (rosso): minaccia nota trovata da ClamAV.\n"
            "  - Sospetto (arancione): solo YARA ha trovato qualcosa. Da valutare:\n"
            "    puo' colpire anche programmi legittimi (falso positivo).\n"
            "  - Pulito (verde): nessun riscontro. NON significa 'sicuro': nessuno\n"
            "    scanner puo' garantirlo.\n\n"
            "SCANSIONE\n"
            "  'Scegli cartella' o 'Scegli file', poi 'Scansiona'. ClamAV analizza\n"
            "  tutta la cartella in una sola passata (la prima volta impiega qualche\n"
            "  secondo per caricare le firme). A fine scansione viene salvato un\n"
            "  report con l'impronta SHA-256 di ogni file nella cartella 'report'.\n\n"
            "QUARANTENA\n"
            "  Di base Lanterna SEGNALA soltanto, non tocca nulla. Per isolare dei\n"
            "  file: selezionali nella lista e premi 'Quarantena selezionati'. I file\n"
            "  vengono SPOSTATI (non cancellati) nella cartella 'quarantena' e si\n"
            "  possono ripristinare.\n\n"
            "SORVEGLIANZA IN TEMPO REALE\n"
            "  Scegli una cartella (es. Download) e premi 'Avvia sorveglianza':\n"
            "  ogni file nuovo o modificato viene controllato e, se sospetto,\n"
            "  compare nella lista. Con 'Quarantena automatica' attiva, i file\n"
            "  trovati vengono isolati subito (reversibile).\n\n"
            "MENU PROCESSO (solo Linux)\n"
            "  Alza o abbassa la priorita' di Lanterna. 'Bassa' usa meno CPU durante\n"
            "  una scansione lunga; 'Alta' richiede di avviare con 'sudo'.\n\n"
            "PRIVACY\n"
            "  Lanterna lavora solo in locale: niente account, niente telemetria,\n"
            "  niente invio di file all'esterno.\n\n"
            "Progetto indipendente, non affiliato al progetto ClamAV.\n"
        )
        fin = tk.Toplevel(self)
        fin.title("Lanterna — Guida")
        fin.geometry("620x560")
        fin.configure(bg=SFONDO)
        tk.Label(fin, text="Guida di Lanterna", bg=SCURO, fg="white",
                 font=("Segoe UI", 14, "bold"), anchor="w", padx=14, pady=10).pack(fill="x")
        cornice = ttk.Frame(fin, padding=10)
        cornice.pack(fill="both", expand=True)
        txt = tk.Text(cornice, wrap="word", font=("Segoe UI", 10),
                      bg="white", relief="flat", padx=10, pady=10)
        sb = ttk.Scrollbar(cornice, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=sb.set)
        txt.insert("1.0", testo)
        txt.configure(state="disabled")
        txt.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        ttk.Button(fin, text="Chiudi", command=fin.destroy).pack(pady=8)

    def _info(self) -> None:
        messagebox.showinfo(
            "Informazioni",
            f"Lanterna {__version__}\n"
            "Scanner anti-malware multipiattaforma (Windows e Linux)\n"
            "Motori: ClamAV + YARA\n\n"
            "Ideato da Fabio C.\n"
            "Licenza GPL-2.0-or-later\n\n"
            "Progetto indipendente, non affiliato al progetto ClamAV.")

    def destroy(self) -> None:
        if self.sentinella and self.sentinella.attiva:
            self.sentinella.ferma()
        super().destroy()


def avvia(cartella_regole: str | None = None) -> None:
    App(cartella_regole=cartella_regole).mainloop()
