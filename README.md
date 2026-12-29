<p align="center">
  <a href="https://ag.tavardt.com/it/">
    <img src="https://ag.tavardt.com/assets/img/tavardt-banner.png" alt="TAVARDT" width="1024" />
  </a>
</p>

# Auditor Header HTTP & ACN & GDPR Art. 32

[![CI](https://github.com/TAVARDT-Italia/analisi-header-sicurezza-acn/actions/workflows/ci.yml/badge.svg)](https://github.com/TAVARDT-Italia/analisi-header-sicurezza-acn/actions/workflows/ci.yml)
[![TAVARDT Diagnostica Web](https://img.shields.io/badge/TAVARDT-Diagnostica%20Web-1e00ff.svg)](https://tools.tavardt.com/it/analisi-header-sicurezza/)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Linee guida Agenzia per la Cybersicurezza Nazionale (ACN) e Articolo 32 del GDPR per la sicurezza HTTP in Italia

***

## 1. Ambito Tecnico e Normativo

* **Strict-Transport-Security (HSTS)** (`max-age >= 15552000s`)
* **Content-Security-Policy (CSP)**
* **Protezione Anti-Clickjacking (X-Frame-Options / frame-ancestors)**
* **X-Content-Type-Options (nosniff)**
* **Referrer-Policy**
* **Permissions-Policy**
* **Oscuramento Versione Server (Server / X-Powered-By)**

***

## 2. Avvio Rapido (CLI Zero Dipendenze)

```bash
python scanner.py https://ag.tavardt.com/it/
python scanner.py https://ag.tavardt.com/it/ --markdown --strict
```

```text
==============================================================
  TAVARDT: Auditor HTTP Sicurezza & ACN & GDPR Art. 32
==============================================================
  Obiettivo: https://ag.tavardt.com/it/
  Punteggio:  [####################] 100/100 (Voto A+)
  Stato: CONFORME (>= 80)
==============================================================
```

***

## 3. Automazione GitHub Actions (CI/CD)

```yaml
name: HTTP Security Audit
on: [push, pull_request]

jobs:
  http-security:
    runs-on: ubuntu-latest
    steps:
      - uses: TAVARDT-Italia/analisi-header-sicurezza-acn@v1
        with:
          target: https://ag.tavardt.com/it/
          strict: "true"
          format: "markdown"
```

***

## 4. Test Automatizzati

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

***

## 5. Domande Frequenti (FAQ Legale e Tecnica)

### 1. Come si collegano gli header HTTP alle linee guida ACN e al GDPR Art. 32?

L’Art. 32 del GDPR richiede misure tecniche adeguate per proteggere i dati. HSTS, CSP e `Referrer-Policy` prevengono downgrade TLS, XSS e fuga di parametri sensibili.

### 2. Perché l’esposizione di `Server` o `X-Powered-By` riduce il punteggio?

Mostrare la versione esatta del server web o di PHP/Node facilita l’individuazione automatica di CVE note.

### 3. `CSP frame-ancestors` è accettato al posto di `X-Frame-Options`?

Sì. L’auditor considera valida sia la direttiva `frame-ancestors` in CSP sia `X-Frame-Options`.

### 4. Qual è il `max-age` minimo richiesto per HSTS?

Almeno `15552000` secondi (6 mesi), con `31536000` (1 anno) raccomandato.

### 5. Come integrare il controllo in CI/CD su GitHub?

Imposta `strict: "true"` nella GitHub Action per bloccare automaticamente i deploy con punteggio inferiore a 80/100.

***

## Link Utili

* **Analizzatore Web Gratuito:** https://tools.tavardt.com/it/analisi-header-sicurezza/
* **Portale Aziendale:** https://ag.tavardt.com/it/
* **Contatto Tecnico:** https://ag.tavardt.com/it/contatto/

***

## Licenza

Distribuito con Licenza MIT. Vedi [LICENSE](LICENSE).

© 2026 TAVARDT.
