"""
Web Audit Tool (v0.4)
Controllo HTTP, header di sicurezza, cookie, form/input HTML,
percorsi comuni, porte base, certificato TLS e report .txt con riepilogo.
Da usare esclusivamente su ambienti locali o target esplicitamente autorizzati.
"""

import argparse
from datetime import datetime
from html.parser import HTMLParser
from pathlib import Path
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
]

INFO_HEADERS = [
    "Server",
    "X-Powered-By",
]

COMMON_PORTS = [80, 443, 22, 8000, 8080]

COMMON_PATHS = [
    "robots.txt",
    "sitemap.xml",
    ".git/HEAD",
    ".env",
    "admin/",
    "login/",
]


class FormInputParser(HTMLParser):
    """Estrae form e relativi campi input/textarea/select da una pagina HTML."""

    def __init__(self) -> None:
        super().__init__()
        self.forms: list[dict] = []
        self._current_form: dict | None = None
        self.orphan_inputs: list[dict] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_dict = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._current_form = {
                "action": attr_dict.get("action", "(stesso URL)"),
                "method": attr_dict.get("method", "GET").upper(),
                "inputs": [],
            }
            self.forms.append(self._current_form)
        elif tag in ("input", "textarea", "select"):
            field_info = {
                "tag": tag,
                "name": attr_dict.get("name") or attr_dict.get("id") or "(senza nome)",
                "type": attr_dict.get("type", "text" if tag == "input" else tag),
            }
            if self._current_form is not None:
                self._current_form["inputs"].append(field_info)
            else:
                self.orphan_inputs.append(field_info)

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._current_form is not None:
            self._current_form = None


def normalize_url(target: str) -> str:
    target = target.strip()
    if not target.startswith(("http://", "https://")):
        return f"http://{target}"
    return target


def extract_host(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    return parsed.hostname or ""


def sanitize_filename(text: str) -> str:
    return "".join(ch if ch.isalnum() or ch in ("-", "_", ".") else "_" for ch in text)


def scan_ports(host: str, ports: list[int], timeout: float = 1.0) -> list[int]:
    open_ports = []
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((host, port)) == 0:
                open_ports.append(port)
    return open_ports


def inspect_tls(host: str, port: int = 443, timeout: float = 3.0) -> list[str]:
    lines = [f"\n--- Certificato TLS ({host}:{port}) ---"]
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert()
                if not cert:
                    lines.append("[NOTA] Connessione TLS attiva, certificato non verificato o vuoto.")
                    return lines
                subject = dict(x[0] for x in cert.get("subject", ()))
                issuer = dict(x[0] for x in cert.get("issuer", ()))
                not_after = cert.get("notAfter", "N/D")
                lines.append(f"Soggetto (CN): {subject.get('commonName', 'N/D')}")
                lines.append(f"Emittente (CN): {issuer.get('commonName', 'N/D')}")
                lines.append(f"Scadenza: {not_after}")
    except Exception as exc:
        lines.append(f"[NOTA] Impossibile leggere il certificato TLS: {exc}")
    return lines


def analyze_cookies(raw_headers: list[tuple[str, str]], is_https: bool) -> tuple[list[str], int, int]:
    lines = ["\n--- Cookie (Set-Cookie) ---"]
    set_cookies = [v for k, v in raw_headers if k.lower() == "set-cookie"]
    if not set_cookies:
        lines.append("Nessun cookie impostato nella risposta.")
        return lines, 0, 0

    cookie_warnings_count = 0
    for idx, cookie_str in enumerate(set_cookies, start=1):
        parts = [p.strip() for p in cookie_str.split(";")]
        cookie_name_val = parts[0] if parts else "(cookie)"
        cookie_name = cookie_name_val.split("=", 1)[0]
        flags_lower = {p.lower(): p for p in parts[1:]}

        has_httponly = "httponly" in flags_lower
        has_secure = "secure" in flags_lower
        samesite = next((v for k, v in flags_lower.items() if k.startswith("samesite")), None)

        warnings = []
        if not has_httponly:
            warnings.append("manca HttpOnly")
        if not has_secure:
            warnings.append("manca Secure su HTTPS" if is_https else "manca Secure (pagina in HTTP)")
        if not samesite:
            warnings.append("manca SameSite")

        if warnings:
            cookie_warnings_count += 1
            lines.append(f"[ATTENZIONE] Cookie #{idx} '{cookie_name}' -> {', '.join(warnings)}")
        else:
            lines.append(f"[OK]         Cookie #{idx} '{cookie_name}' (flag principali presenti)")

    return lines, len(set_cookies), cookie_warnings_count


def analyze_html_forms(html_text: str) -> tuple[list[str], int, int]:
    lines = ["\n--- Form e campi input HTML ---"]
    parser = FormInputParser()
    try:
        parser.feed(html_text)
    except Exception as exc:
        lines.append(f"[NOTA] Impossibile analizzare l'HTML: {exc}")
        return lines, 0, 0

    total_inputs = sum(len(f["inputs"]) for f in parser.forms) + len(parser.orphan_inputs)

    if not parser.forms and not parser.orphan_inputs:
        lines.append("Nessun <form> o campo <input> rilevato nella pagina.")
        return lines, 0, 0

    for idx, form in enumerate(parser.forms, start=1):
        lines.append(f"Form #{idx}: method={form['method']} | action={form['action']}")
        if not form["inputs"]:
            lines.append("  (nessun campo input/textarea/select interno)")
        else:
            for inp in form["inputs"]:
                lines.append(f"  - <{inp['tag']}> name='{inp['name']}' type='{inp['type']}'")

    if parser.orphan_inputs:
        lines.append("Campi input fuori da un <form>:")
        for inp in parser.orphan_inputs:
            lines.append(f"  - <{inp['tag']}> name='{inp['name']}' type='{inp['type']}'")

    return lines, len(parser.forms), total_inputs


def check_common_paths(base_url: str, timeout: int = 4) -> tuple[list[str], int, int]:
    lines = ["\n--- Verifica percorsi comuni ---"]
    parsed = urllib.parse.urlparse(base_url)
    root_url = f"{parsed.scheme}://{parsed.netloc}/"

    found_200 = 0
    interesting_other = 0

    for path in COMMON_PATHS:
        test_url = urllib.parse.urljoin(root_url, path)
        req = urllib.request.Request(
            test_url,
            headers={"User-Agent": "WebAudit-Lab/0.4 (Authorized Security Testing)"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                found_200 += 1
                lines.append(f"[TROVATO - {resp.status}] /{path}")
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                interesting_other += 1
                lines.append(f"[PROTETTO/PRESENTE - {exc.code}] /{path}")
            elif exc.code == 404:
                lines.append(f"[NON TROVATO - 404] /{path}")
            else:
                interesting_other += 1
                lines.append(f"[STATO {exc.code}] /{path}")
        except urllib.error.URLError as exc:
            lines.append(f"[ERRORE CONNESSIONE] /{path}: {exc.reason}")

    return lines, found_200, interesting_other


def save_txt_report(report_text: str, host: str, output_dir: str = "reports") -> Path:
    folder = Path(output_dir)
    folder.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_host = sanitize_filename(host or "target")
    file_path = folder / f"audit_{safe_host}_{stamp}.txt"
    file_path.write_text(report_text, encoding="utf-8")
    return file_path


def audit_target(target: str, timeout: int = 6, save_report: bool = True) -> None:
    timestamp_human = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    url = normalize_url(target)
    host = extract_host(url)

    lines: list[str] = [f"=== Audit target: {url} ===", f"Data/Ora: {timestamp_human}"]

    if not host:
        lines.append("[ERRORE] Host non valido.")
        output = "\n".join(lines)
        print(output)
        return

    try:
        ip = socket.gethostbyname(host)
        lines.append(f"Host: {host} -> IP: {ip}")
    except socket.gaierror as exc:
        lines.append(f"[ERRORE] Impossibile risolvere '{host}': {exc}")
        output = "\n".join(lines)
        print(output)
        if save_report:
            path = save_txt_report(output, host)
            print(f"\n[REPORT SALVATO] {path}")
        return

    open_ports = scan_ports(host, COMMON_PORTS)
    lines.append(f"Porte aperte tra {COMMON_PORTS}: {open_ports if open_ports else 'nessuna'}")

    req = urllib.request.Request(
        url,
        headers={"User-Agent": "WebAudit-Lab/0.4 (Authorized Security Testing)"},
    )

    raw_headers: list[tuple[str, str]] = []
    headers_map: dict[str, str] = {}
    body_text = ""
    final_url = url
    reachable = False

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            reachable = True
            final_url = resp.geturl()
            raw_headers = list(resp.headers.items())
            headers_map = {k.lower(): v for k, v in raw_headers}
            body_bytes = resp.read(500_000)
            charset = resp.headers.get_content_charset() or "utf-8"
            body_text = body_bytes.decode(charset, errors="replace")
            lines.append(f"\nStato HTTP: {resp.status} | URL finale: {final_url}")
    except urllib.error.HTTPError as exc:
        reachable = True
        raw_headers = list(exc.headers.items()) if exc.headers else []
        headers_map = {k.lower(): v for k, v in raw_headers}
        try:
            body_text = exc.read(200_000).decode("utf-8", errors="replace")
        except Exception:
            body_text = ""
        lines.append(f"\nRisposta HTTP con codice: {exc.code}")
    except urllib.error.URLError as exc:
        lines.append(f"\n[ERRORE] Connessione HTTP/HTTPS non riuscita: {exc.reason}")

    present_sec_headers = 0
    missing_sec_headers = 0
    info_headers_found = 0
    cookie_count = 0
    cookie_warnings = 0
    forms_count = 0
    inputs_count = 0
    paths_200 = 0
    paths_other = 0

    if headers_map:
        lines.append("\n--- Header di sicurezza ---")
        for header in SECURITY_HEADERS:
            val = headers_map.get(header.lower())
            if val:
                present_sec_headers += 1
                lines.append(f"[OK]       {header}: {val}")
            else:
                missing_sec_headers += 1
                lines.append(f"[MANCANTE] {header}")

        lines.append("\n--- Header informativi ---")
        for header in INFO_HEADERS:
            val = headers_map.get(header.lower())
            if val:
                info_headers_found += 1
                lines.append(f"[NOTA]     {header}: {val}")
        if info_headers_found == 0:
            lines.append("Nessun header informativo evidente rilevato.")

        cookie_lines, cookie_count, cookie_warnings = analyze_cookies(
            raw_headers, is_https=final_url.startswith("https://")
        )
        lines.extend(cookie_lines)

    if body_text:
        form_lines, forms_count, inputs_count = analyze_html_forms(body_text)
        lines.extend(form_lines)

    if reachable:
        path_lines, paths_200, paths_other = check_common_paths(final_url)
        lines.extend(path_lines)

    if url.startswith("https://") or final_url.startswith("https://") or 443 in open_ports:
        lines.extend(inspect_tls(host, 443))

    summary_lines = [
        "\n=== Riepilogo di quanto trovato ===",
        f"- Porte aperte rilevate: {len(open_ports)}",
        f"- Header di sicurezza presenti: {present_sec_headers}/{len(SECURITY_HEADERS)} (mancanti: {missing_sec_headers})",
        f"- Header informativi rilevati: {info_headers_found}",
        f"- Cookie rilevati: {cookie_count} (con avvisi flag: {cookie_warnings})",
        f"- Form HTML trovati: {forms_count} | Campi input/textarea/select totali: {inputs_count}",
        f"- Percorsi comuni accessibili (200): {paths_200} | Altri stati notevoli (es. 401/403): {paths_other}",
    ]
    lines.extend(summary_lines)

    output = "\n".join(lines)
    print(output)

    if save_report:
        report_path = save_txt_report(output, host)
        print(f"\n[REPORT SALVATO] {report_path}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Web Audit Tool - Analisi base HTTP, header, cookie, form, percorsi, porte e TLS."
    )
    parser.add_argument("target", help="URL o IP/host di laboratorio (es. http://127.0.0.1:8000)")
    parser.add_argument("--timeout", type=int, default=6, help="Timeout richieste HTTP in secondi (default: 6)")
    parser.add_argument("--no-report", action="store_true", help="Non salva il file di report .txt")

    args = parser.parse_args()
    audit_target(args.target, timeout=args.timeout, save_report=not args.no_report)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Uso: python web_audit.py <url_o_ip> [--timeout N] [--no-report]")
        print("Esempio: python web_audit.py http://127.0.0.1:8000")
        sys.exit(1)
    main()