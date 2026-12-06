# SSH Log Analyzer

Piccolo strumento da riga di comando scritto in Python per analizzare file di log SSH (come `auth.log`) e individuare gli indirizzi IP che superano una determinata soglia di tentativi di accesso falliti.

Progetto sviluppato a scopo didattico e di laboratorio nell'ambito dello studio della cybersecurity.

## Funzionalità

* Analisi di file di log SSH in sola lettura.
* Conteggio dei tentativi di autenticazione falliti (`Failed password`) raggruppati per indirizzo IP.
* Filtro basato su una soglia minima personalizzabile (`--soglia`).
* Output strutturato in formato JSON a schermo oppure esportabile su file (`--json`).
* Nessuna dipendenza esterna: utilizza solo la libreria standard di Python 3.

## Struttura del progetto

* `analyzer.py` — Script principale per l'analisi dei log.
* `sample_auth.log` — File di log di esempio con dati fittizi per testare lo script in sicurezza.

## Requisiti

* Python 3.10 o superiore.

## Utilizzo

1. Eseguire l'analisi sul file di esempio con soglia predefinita (3 tentativi):
   ```bash
   python analyzer.py