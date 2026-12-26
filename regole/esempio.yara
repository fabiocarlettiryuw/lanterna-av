/*
 Regola di esempio, innocua. Non rileva malware reale: serve solo a
 verificare che il motore YARA funzioni. Sostituiscila con pacchetti
 veri (es. YARA Forge) prima dell'uso.
*/
rule lanterna_marcatore_di_prova
{
    meta:
        descrizione = "Marcatore innocuo per il collaudo"
        autore = "Lanterna"
    strings:
        $m = "LANTERNA-MARCATORE-INNOCUO"
    condition:
        $m
}
