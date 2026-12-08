# Web Audit Tool (`web_audit.py`)

Strumento didattico in Python (basato esclusivamente sulla libreria standard) per effettuare controlli di superficie e configurazione su applicazioni web in **ambienti locali o target esplicitamente autorizzati**.

## Funzionalità attuali

- **Risoluzione host e porte comuni:** verifica la risoluzione IP e controlla un elenco base di porte TCP (`80`, `443`, `22`, `8000`, `8080`).
- **Analisi header HTTP:** controlla la presenza di header di sicurezza comuni (`Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`) e segnala header informativi (`Server`, `X-Powered-By`).
- **Controllo cookie:** ispeziona `Set-Cookie` e segnala l'assenza di flag come `HttpOnly`, `Secure` o `SameSite`.
- **Parsing form e input HTML:** estrae `<form>` (`method`, `action`) e campi `<input>`, `<textarea>`, `<select>`.
- **Verifica percorsi comuni:** controlla alcuni percorsi tipici (`robots.txt`, `sitemap.xml`, `.git/HEAD`, `.env`, `admin/`, `login/`).
- **Ispezione TLS:** legge soggetto, emittente e scadenza del certificato quando è presente HTTPS o la porta `443` è aperta.
- **Riepilogo e report `.txt`:** stampa un conteggio di quanto trovato e salva il report in `reports/`.

## Requisiti

- **Python 3.10+** (nessuna dipendenza esterna richiesta).

## Utilizzo

Esempio su un server locale di test:

```bash
python -m http.server 8000
python web_audit.py [http://127.0.0.1:8000](http://127.0.0.1:8000)