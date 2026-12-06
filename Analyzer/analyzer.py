import argparse
import json
import re
from collections import Counter
from pathlib import Path

# Pattern per individuare i tentativi falliti nei log standard di SSH (scritti in inglese dal sistema)
FAILED_PATTERN = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from (\d{1,3}(?:\.\d{1,3}){3})"
)


def analizza_log(percorso_log: Path, soglia: int) -> dict[str, int]:
    ip_falliti: Counter[str] = Counter()
    with percorso_log.open("r", encoding="utf-8", errors="ignore") as f:
        for riga in f:
            corrispondenza = FAILED_PATTERN.search(riga)
            if corrispondenza:
                _, ip = corrispondenza.groups()
                ip_falliti[ip] += 1
    return {ip: conteggio for ip, conteggio in ip_falliti.most_common() if conteggio >= soglia}


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Analizza i tentativi di accesso SSH falliti da un file di log."
    )
    parser.add_argument(
        "--file",
        type=Path,
        default=Path("sample_auth.log"),
        help="Percorso del file di log da analizzare (predefinito: sample_auth.log)",
    )
    parser.add_argument(
        "--soglia",
        type=int,
        default=3,
        help="Numero minimo di tentativi falliti per segnalare un IP (predefinito: 3)",
    )
    parser.add_argument(
        "--json",
        dest="json_out",
        type=Path,
        help="Salva i risultati in un file JSON invece di stamparli a schermo",
    )
    args = parser.parse_args()

    if not args.file.exists():
        raise SystemExit(f"Errore: file non trovato -> {args.file}")

    if args.soglia < 1:
        raise SystemExit("Errore: il valore di --soglia deve essere almeno 1.")

    avvisi = analizza_log(args.file, args.soglia)
    risultato = {
        "file_analizzato": str(args.file),
        "soglia_impostata": args.soglia,
        "ip_sospetti": [
            {"indirizzo_ip": ip, "tentativi_falliti": conteggio}
            for ip, conteggio in avvisi.items()
        ],
    }

    if args.json_out:
        args.json_out.write_text(json.dumps(risultato, indent=2), encoding="utf-8")
        print(f"Report salvato con successo in: {args.json_out}")
    else:
        print(json.dumps(risultato, indent=2))


if __name__ == "__main__":
    main()