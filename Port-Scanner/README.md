# TCP Port & Service Scanner

Script didattico in Python per scansionare un intervallo di porte TCP su un indirizzo IP o un sito/dominio, identificare il tipo di servizio e provare a leggere l'eventuale banner iniziale.

## Funzionamento
- **Normalizzazione target:** accetta indirizzi IP (es. `127.0.0.1`), domini/siti (es. `scanme.nmap.org`) o URL completi estraendo l'hostname tramite `urllib.parse.urlparse`.
- **Risoluzione DNS:** converte il nome del sito in indirizzo IPv4 con `socket.gethostbyname`.
- **Scansione TCP:** verifica lo stato delle porte nell'intervallo indicato usando `socket` (`AF_INET`, `SOCK_STREAM`) con *timeout* configurabile.
- **Identificazione servizio e banner:** associa la porta a un servizio noto (dizionario interno + `socket.getservbyport`) e tenta di leggere una prima riga di risposta (`banner grabbing`) sulle porte aperte.

## Requisiti
- Python 3.x (nessuna dipendenza esterna richiesta)

## Utilizzo
```bash
python scanner.py