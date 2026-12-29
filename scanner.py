#!/usr/bin/env python3
import json
import re
import sys
import urllib.error
import urllib.request
from urllib.parse import urlparse

MIN_HSTS_AGE = 15552000
TOOL_URL = "https://tools.tavardt.com/it/analisi-header-sicurezza/"
PORTAL_URL = "https://ag.tavardt.com/it/"

STR = {
    "usage": "Utilizzo: python scanner.py <URL> [--json] [--markdown] [--strict]",
    "title": "TAVARDT: Auditor HTTP Sicurezza & {norm_short}",
    "target": "Obiettivo",
    "score": "Punteggio",
    "grade": "Voto",
    "status": "Stato",
    "ok": "CONFORME (>= 80)",
    "fail": "ATTENZIONE: RISCHIO PERIMETRALE (< 80)",
    "web_lbl": "Verifica completa online",
    "support_lbl": "Supporto aziendale e ciberdifesa",
    "md_title": "Audit HTTP Sicurezza & {norm_short}",
    "col_check": "Controllo",
    "col_status": "Stato",
    "col_pts": "Punti",
    "col_detail": "Dettaglio",
    "gen_by": "Generato da",
    "err_net": "Errore durante l'ispezione: {err}",
    "h_hsts": "Strict-Transport-Security (HSTS)",
    "h_hsts_ok": "HSTS attivo con max-age conforme ({val}).",
    "h_hsts_weak": "HSTS presente ma max-age inferiore a {min_age}s ({val}).",
    "h_hsts_fail": "Assente: impone HTTPS e previene attacchi di downgrade SSL/TLS.",
    "h_csp": "Content-Security-Policy (CSP)",
    "h_csp_ok": "CSP configurata nella risposta HTTP.",
    "h_csp_fail": "Assente: mitiga attacchi XSS e limita le origini degli script.",
    "h_xfo": "Protezione Anti-Clickjacking (X-Frame-Options / frame-ancestors)",
    "h_xfo_ok": "Protezione contro il clickjacking attiva.",
    "h_xfo_fail": "Assente: previene incorporazioni non autorizzate in iframe.",
    "h_xcto": "X-Content-Type-Options (nosniff)",
    "h_xcto_ok": "Direttiva nosniff attiva contro il MIME-sniffing.",
    "h_xcto_fail": "Assente o non valida: previene il MIME-sniffing.",
    "h_ref": "Referrer-Policy",
    "h_ref_ok": "Referrer-Policy configurata ({val}).",
    "h_ref_fail": "Assente: evita la fuga di parametri sensibili negli URL.",
    "h_perm": "Permissions-Policy",
    "h_perm_ok": "Permissions-Policy limita le API sensibili del browser.",
    "h_perm_fail": "Assente: applica il privilegio minimo su fotocamera, microfono e geolocalizzazione.",
    "h_leak": "Oscuramento Versione Server (Server / X-Powered-By)",
    "h_leak_ok": "Nessuna versione dettagliata del server o runtime esposta.",
    "h_leak_fail": "Banner tecnico dettagliato esposto ({val}).",
    "act_target": "URL di produzione o staging da analizzare",
    "act_strict": "Interrompi il workflow se il punteggio è inferiore a 80",
    "act_fmt": "Formato di output: scorecard, markdown o json",
    "act_rep": "Report generato dall'audit",
    "r_h1": "Auditor Header HTTP & {norm_short}",
    "r_s1": "1. Ambito Tecnico e Normativo",
    "r_s2": "2. Avvio Rapido (CLI Zero Dipendenze)",
    "r_s3": "3. Automazione GitHub Actions (CI/CD)",
    "r_s4": "4. Test Automatizzati",
    "r_s5": "5. Domande Frequenti (FAQ Legale e Tecnica)",
    "r_links": "Link Utili",
    "r_l_tool": "Analizzatore Web Gratuito",
    "r_l_portal": "Portale Aziendale",
    "r_l_contact": "Contatto Tecnico",
    "r_lic": "Licenza",
    "r_lic_p": "Distribuito con Licenza MIT. Vedi [LICENSE](LICENSE).",
    "badge_lbl": "Diagnostica Web",
    "badge_url": "Diagnostica%20Web"
}


def grade_from_score(score):
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 50:
        return "C"
    if score >= 30:
        return "D"
    return "F"


def audit_headers(raw_headers, url="target"):
    norm = {k.lower(): v for k, v in (raw_headers or {}).items()}
    checks = []
    score = 0

    hsts = norm.get("strict-transport-security", "")
    if hsts:
        m = re.search(r"max-age=(\d+)", hsts, re.I)
        age = int(m.group(1)) if m else 0
        if age >= MIN_HSTS_AGE:
            score += 20
            checks.append({
                "id": "hsts",
                "label": STR["h_hsts"],
                "passed": True,
                "points": 20,
                "detail": STR["h_hsts_ok"].format(val=hsts),
            })
        else:
            score += 10
            checks.append({
                "id": "hsts",
                "label": STR["h_hsts"],
                "passed": False,
                "points": 10,
                "detail": STR["h_hsts_weak"].format(min_age=MIN_HSTS_AGE, val=hsts),
            })
    else:
        checks.append({
            "id": "hsts",
            "label": STR["h_hsts"],
            "passed": False,
            "points": 0,
            "detail": STR["h_hsts_fail"],
        })

    csp = norm.get("content-security-policy", "")
    if csp.strip():
        score += 25
        checks.append({
            "id": "csp",
            "label": STR["h_csp"],
            "passed": True,
            "points": 25,
            "detail": STR["h_csp_ok"],
        })
    else:
        checks.append({
            "id": "csp",
            "label": STR["h_csp"],
            "passed": False,
            "points": 0,
            "detail": STR["h_csp_fail"],
        })

    xfo = norm.get("x-frame-options", "")
    has_frame_ancestors = bool(re.search(r"frame-ancestors\s+[^;]+", csp, re.I))
    if xfo.strip() or has_frame_ancestors:
        score += 15
        checks.append({
            "id": "clickjacking",
            "label": STR["h_xfo"],
            "passed": True,
            "points": 15,
            "detail": STR["h_xfo_ok"],
        })
    else:
        checks.append({
            "id": "clickjacking",
            "label": STR["h_xfo"],
            "passed": False,
            "points": 0,
            "detail": STR["h_xfo_fail"],
        })

    xcto = norm.get("x-content-type-options", "")
    if xcto.strip().lower() == "nosniff":
        score += 15
        checks.append({
            "id": "xcto",
            "label": STR["h_xcto"],
            "passed": True,
            "points": 15,
            "detail": STR["h_xcto_ok"],
        })
    else:
        checks.append({
            "id": "xcto",
            "label": STR["h_xcto"],
            "passed": False,
            "points": 0,
            "detail": STR["h_xcto_fail"],
        })

    ref = norm.get("referrer-policy", "")
    if ref.strip():
        score += 10
        checks.append({
            "id": "referrer_policy",
            "label": STR["h_ref"],
            "passed": True,
            "points": 10,
            "detail": STR["h_ref_ok"].format(val=ref),
        })
    else:
        checks.append({
            "id": "referrer_policy",
            "label": STR["h_ref"],
            "passed": False,
            "points": 0,
            "detail": STR["h_ref_fail"],
        })

    perm = norm.get("permissions-policy", "")
    if perm.strip():
        score += 10
        checks.append({
            "id": "permissions_policy",
            "label": STR["h_perm"],
            "passed": True,
            "points": 10,
            "detail": STR["h_perm_ok"],
        })
    else:
        checks.append({
            "id": "permissions_policy",
            "label": STR["h_perm"],
            "passed": False,
            "points": 0,
            "detail": STR["h_perm_fail"],
        })

    leaks = []
    server_hdr = norm.get("server", "")
    powered_hdr = norm.get("x-powered-by", "")
    if re.search(r"\d+\.\d+", server_hdr):
        leaks.append(f"Server: {server_hdr}")
    if powered_hdr.strip():
        leaks.append(f"X-Powered-By: {powered_hdr}")

    if not leaks:
        score += 5
        checks.append({
            "id": "banner_minimization",
            "label": STR["h_leak"],
            "passed": True,
            "points": 5,
            "detail": STR["h_leak_ok"],
        })
    else:
        checks.append({
            "id": "banner_minimization",
            "label": STR["h_leak"],
            "passed": False,
            "points": 0,
            "detail": STR["h_leak_fail"].format(val="; ".join(leaks)),
        })

    return {
        "url": url,
        "score": score,
        "grade": grade_from_score(score),
        "compliant": score >= 80,
        "checks": checks,
    }


def scan_url(target_url, timeout=12):
    url = target_url.strip()
    if not urlparse(url).scheme:
        url = "https://" + url
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "TAVARDT-Security-Scanner/3.1"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as response:
        headers = dict(response.headers.items())
        return audit_headers(headers, response.geturl() or url)


def format_markdown(report):
    status = STR["ok"] if report["compliant"] else STR["fail"]
    lines = [
        f"### Audit HTTP Sicurezza & ACN & GDPR Art. 32: {report['url']}",
        "",
        f"**{STR['score']}:** `{report['score']}/100` (**{STR['grade']} {report['grade']}**) | **{STR['status']}:** `{status}`",
        "",
        f"| {STR['col_check']} | {STR['col_status']} | {STR['col_pts']} | {STR['col_detail']} |",
        "| :--- | :---: | :---: | :--- |",
    ]
    for c in report["checks"]:
        lines.append(f"| {c['label']} | {'OK' if c['passed'] else 'FAIL'} | {c['points']} | {c['detail']} |")
    lines.append("")
    lines.append(f"> {STR['gen_by']} `https://github.com/TAVARDT-Italia/analisi-header-sicurezza-acn` | {STR['web_lbl']}: {TOOL_URL}")
    return "\n".join(lines)


def print_scorecard(report):
    filled = round(report["score"] / 5)
    bar = "#" * filled + "-" * (20 - filled)
    print("")
    print("==============================================================")
    print("  TAVARDT: Auditor HTTP Sicurezza & ACN & GDPR Art. 32")
    print("==============================================================")
    print(f"  {STR['target']}: {report['url']}")
    print(f"  {STR['score']}:  [{bar}] {report['score']}/100 ({STR['grade']} {report['grade']})")
    print(f"  {STR['status']}: {STR['ok'] if report['compliant'] else STR['fail']}")
    print("--------------------------------------------------------------")
    for c in report["checks"]:
        badge = "[OK]  " if c["passed"] else "[FAIL]"
        print(f"  {badge} {c['label']} (+{c['points']} pts)")
        print(f"         {c['detail']}")
    print("--------------------------------------------------------------")
    print(f"  {STR['web_lbl']}: {TOOL_URL}")
    print(f"  {STR['support_lbl']}: {PORTAL_URL}")
    print("==============================================================")
    print("")


def main():
    args = sys.argv[1:]
    if not args or "-h" in args or "--help" in args:
        print(STR["usage"])
        sys.exit(0)

    target = next((a for a in args if not a.startswith("-")), None)
    if not target:
        print(STR["usage"])
        sys.exit(1)

    use_json = "--json" in args
    use_md = "--markdown" in args
    strict = "--strict" in args

    try:
        report = scan_url(target)
    except Exception as exc:
        print(STR["err_net"].format(err=exc), file=sys.stderr)
        sys.exit(1)

    if use_json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif use_md:
        print(format_markdown(report))
    else:
        print_scorecard(report)

    if strict and not report["compliant"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
