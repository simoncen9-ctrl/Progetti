import socket
import sys
from datetime import datetime
from urllib.parse import urlparse


# Etichette personalizzate per porte comuni o usate nei test locali
SERVIZI_PERSONALIZZATI = {
    21: "FTP (File Transfer)",
    22: "SSH (Remote Shell)",
    23: "Telnet (Unencrypted Remote Shell)",
    25: "SMTP (Mail Transfer)",
    53: "DNS (Domain Name System)",
    80: "HTTP (Web)",
    443: "HTTPS (Secure Web)",
    3306: "MySQL (Database)",
    3389: "RDP (Remote Desktop)",
    8000: "HTTP / Dev Server",
    8080: "HTTP-Alt / Proxy",
}


def normalizza_target(target_grezzo: str) -> str:
    """
    Estrae solo l'indirizzo IP o il dominio/sito se l'utente inserisce
    anche un URL completo (es. 'https://example.com/pagina' -> 'example.com').
    """
    valore = target_grezzo.strip()
    if not valore:
        return ""

    if "://" in valore:
        parsed = urlparse(valore)
        return parsed.hostname or ""

    # Rimuove eventuali percorsi o barre finali (es. 'example.com/test')
    return valore.split("/")[0].strip()


def identifica_servizio(porta: int) -> str:
    """
    Restituisce il nome del servizio associato alla porta TCP usando
    prima il dizionario personalizzato e poi il database di sistema.
    """
    if porta in SERVIZI_PERSONALIZZATI:
        return SERVIZI_PERSONALIZZATI[porta]

    try:
        return socket.getservbyport(porta, "tcp")
    except OSError:
        return "Servizio non identificato"


def leggi_banner(target_ip: str, porta: int, timeout: float = 0.8) -> str:
    """
    Prova a leggere un eventuale banner iniziale inviato dal servizio sulla porta aperta.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((target_ip, porta))
            # Invia una richiesta HTTP minima nel caso sia un server web in attesa di input
            if porta in (80, 8000, 8080):
                sock.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
            dati = sock.recv(256)
            if not dati:
                return ""
            prima_riga = dati.decode("utf-8", errors="ignore").splitlines()
            return prima_riga[0].strip() if prima_riga else ""
    except OSError:
        return ""


def scansiona_porta(target_ip: str, porta: int, timeout: float = 0.5) -> bool:
    """
    Restituisce True se la porta TCP risulta aperta, False altrimenti.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((target_ip, porta)) == 0


def main() -> None:
    print("=== TCP Port & Service Scanner ===")

    target_input = input(
        "Inserisci indirizzo IP o SITO da scansionare (es. 127.0.0.1 o scanme.nmap.org): "
    )
    target = normalizza_target(target_input)
    if not target:
        print("Errore: devi inserire un indirizzo IP o un sito valido.")
        sys.exit(1)

    try:
        target_ip = socket.gethostbyname(target)
    except socket.gaierror:
        print(f"Errore: impossibile risolvere '{target}'. Controlla che l'indirizzo o il sito esista.")
        sys.exit(1)

    try:
        porta_inizio = int(input("Porta iniziale (es. 1): ").strip())
        porta_fine = int(input("Porta finale (es. 1024): ").strip())
    except ValueError:
        print("Errore: inserisci numeri interi validi per le porte.")
        sys.exit(1)

    if porta_inizio < 1 or porta_fine > 65535 or porta_inizio > porta_fine:
        print("Errore: l'intervallo di porte deve essere compreso tra 1 e 65535 e avere inizio <= fine.")
        sys.exit(1)

    print(f"\nScansione di {target} ({target_ip}) dalle porte {porta_inizio} alla {porta_fine}...")
    inizio = datetime.now()
    porte_aperte = []

    for porta in range(porta_inizio, porta_fine + 1):
        if scansiona_porta(target_ip, porta):
            servizio = identifica_servizio(porta)
            banner = leggi_banner(target_ip, porta)
            porte_aperte.append((porta, servizio, banner))

            riga = f"[APERTA] Porta {porta}/tcp  ->  Tipo servizio: {servizio}"
            if banner:
                riga += f"  |  Banner: {banner}"
            print(riga)

    durata = datetime.now() - inizio
    print("\n--- Riepilogo ---")
    print(f"Porte aperte trovate: {len(porte_aperte)}")
    print(f"Tempo impiegato: {durata.total_seconds():.2f} secondi")


if __name__ == "__main__":
    main()