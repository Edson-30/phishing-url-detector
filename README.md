# 🛡️ Phishing URL Detector

A small end-to-end project that classifies a URL as **legitimate**, **suspicious** or **phishing**,
with a Streamlit web interface that explains *why*. Two independent signals are combined:

```
                ┌─► 27 lexical features ─► supervised ML model ─► phishing probability ─┐
URL ────────────┤                                                                        ├─► final verdict + explanation
                └─► VirusTotal API v3 (70+ security engines) ─► detection counts ───────┘
```

The ML analysis works on the URL **as text only** – the site is never visited, so inspecting a malicious link is safe.
The VirusTotal check is optional (see below).

## Project structure

| File | Purpose |
|------|---------|
| `features.py` | Turns a URL into 27 numeric features and produces human-readable red/green flags |
| `make_demo_dataset.py` | Generates a **synthetic** 6,000-URL demo dataset so the project runs immediately |
| `vt.py` | VirusTotal API v3 client (lookup, submit-if-unknown, polling, readable errors) |
| `train.py` | Trains Logistic Regression, Random Forest and Gradient Boosting; saves the best (by F1) |
| `app.py` | Streamlit interface |
| `models/` | Saved model (`phishing_model.joblib`) and metrics (`metadata.json`) |
| `requirements.txt` | Python dependencies |

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python make_demo_dataset.py     # creates data/demo_urls.csv (synthetic)
python train.py                 # trains + saves the model
streamlit run app.py            # opens http://localhost:8501
```

## ⚠️ Use a real dataset for real results

The bundled demo data is **synthetic and template-generated**, so the model scores ~100 % on it.
That number says nothing about real-world performance. Before relying on this tool, train on real labelled data, e.g.:

- **PhiUSIIL Phishing URL Dataset** (UCI Machine Learning Repository)
- **Malicious URLs dataset** (Kaggle)
- Phishing feeds such as **PhishTank** / **OpenPhish** (phishing) combined with the **Tranco** top-sites list (legitimate)

Then run:

```bash
python train.py --data path/to/your.csv --url-col url --label-col label
```

Labels `1`, `phishing`, `bad`, `malicious`, `defacement`, `malware` are treated as positive; everything else as legitimate.

## VirusTotal integration

1. Get a free API key at <https://www.virustotal.com> (profile → API key).
2. Provide it in **one** of these ways (checked in this order):
   - paste it in the app sidebar;
   - `.streamlit/secrets.toml` → `VT_API_KEY = "..."` (copy `.streamlit/secrets.toml.example`);
   - environment variable `VT_API_KEY`.

**How it is combined with the ML model:** VirusTotal ≥ 3 malicious engines → high risk; 1–2 malicious/suspicious → at least
medium; the final verdict is the *more cautious* of the ML and VirusTotal results, and the app tells you when they disagree
(brand-new phishing pages are often not yet known to VirusTotal, which is exactly where the ML model helps).

**Things to know**
- The free API allows **4 requests/minute and 500/day**. Results are cached for 10 minutes.
- When VirusTotal doesn't know a URL, the app can **submit it for scanning**. Submitted URLs become visible to the VirusTotal
  community – untick *Submit unknown URLs* in the sidebar for private links (e.g. ones containing tokens).
- With VirusTotal enabled, the URL is sent to a third party. With it off, everything stays local.
- Never commit your key: `.streamlit/secrets.toml` is in `.gitignore`.

## Features used

- **Length/structure:** URL, host, path and query length; counts of dots, hyphens, slashes, digits, special chars, parameters
- **Host:** number of subdomains, IP address instead of domain, punycode (`xn--`), non-standard port, longest host token
- **Tricks:** `@` symbol, `//` in path, URL shorteners, percent-encoding, brand names on the wrong domain
- **Keywords:** `login`, `verify`, `secure`, `account`, … and risky TLDs (`.xyz`, `.top`, `.tk`, …)
- **Randomness:** Shannon entropy of URL and host
- **Protocol:** HTTPS present or not

## How the verdict is decided

| ML phishing probability | ML level |
|---|---|
| ≥ 75 % | 🚨 High |
| 40 – 75 % | ⚠️ Medium |
| < 40 % | ✅ Low |

The final verdict is the higher of the ML level and the VirusTotal level. Thresholds live in `combine()` in `app.py` – tune them to trade false alarms against missed phishing.

## Limitations

- **ML model uses lexical features only.** No WHOIS/domain age, SSL certificate or page content (VirusTotal partly covers reputation).
- Attackers adapt; a model needs periodic retraining on fresh data.
- Compromised legitimate sites hosting phishing pages can look clean by URL alone.
- HTTPS does **not** mean a site is safe.
- This is an educational project, not a replacement for enterprise email/web security.

## Ideas for improvement

- Add domain-age, DNS and certificate features (with timeouts and caching)
- Other reputation sources (Google Safe Browsing, URLhaus, PhishTank)
- Character-level CNN/LSTM or TF-IDF char n-grams on the raw URL
- Hyperparameter search and cross-validation
- Batch CSV upload in the Streamlit app
- SHAP values for per-prediction explanations

## License

MIT – free to use and modify.
