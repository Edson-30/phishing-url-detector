"""Streamlit UI: paste a URL, get a verdict from the ML model + VirusTotal."""
import json
import os
from datetime import datetime
from pathlib import Path

import joblib
import pandas as pd
import streamlit as st

import vt
from features import FEATURE_NAMES, explain, extract_features, normalize

MODEL_PATH = Path("models/phishing_model.joblib")
META_PATH = Path("models/metadata.json")
EXAMPLES = {
    "✅ Safe": "https://www.github.com/streamlit/streamlit",
    "🎣 Fake login": "http://paypal.secure-login.verify-account-93k2.xyz/signin.php?cmd=_login",
    "🌐 IP address": "http://192.168.44.12/apple/login.php?id=a8f3k2",
}

st.set_page_config(page_title="Phishing URL Detector", page_icon="🛡️", layout="wide")

st.markdown("""
<style>
.block-container{max-width:1100px;padding-top:2rem}
.hero{padding:1.3rem 1.6rem;border-radius:16px;margin-bottom:1rem;
      background:linear-gradient(135deg,rgba(99,102,241,.20),rgba(20,184,166,.14));
      border:1px solid rgba(128,128,128,.25)}
.hero h1{margin:0;font-size:1.9rem}
.hero p{margin:.3rem 0 0;opacity:.75}
.verdict{padding:1.2rem 1.5rem;border-radius:16px;border:1px solid;margin:1rem 0}
.verdict h2{margin:0 0 .25rem;font-size:1.6rem}
.verdict p{margin:0;opacity:.85}
.v-2{background:rgba(239,68,68,.13);border-color:rgba(239,68,68,.55)}
.v-1{background:rgba(245,158,11,.13);border-color:rgba(245,158,11,.55)}
.v-0{background:rgba(34,197,94,.13);border-color:rgba(34,197,94,.55)}
.bar{height:12px;border-radius:99px;background:rgba(128,128,128,.25);overflow:hidden;margin:.4rem 0 1rem}
.bar>div{height:100%;border-radius:99px}
.urlbox{font-family:monospace;padding:.6rem .9rem;border-radius:10px;word-break:break-all;
        background:rgba(128,128,128,.12);border:1px solid rgba(128,128,128,.25)}
.chip{display:inline-block;padding:.15rem .65rem;border-radius:99px;font-size:.8rem;margin:.1rem;
      background:rgba(128,128,128,.18)}
</style>
""", unsafe_allow_html=True)


# ---------- helpers ----------
@st.cache_resource
def load_model():
    return joblib.load(MODEL_PATH)


def get_secret_key() -> str:
    try:
        if "VT_API_KEY" in st.secrets:
            return st.secrets["VT_API_KEY"]
    except Exception:
        pass
    return os.environ.get("VT_API_KEY", "")


@st.cache_data(ttl=600, show_spinner=False)
def vt_lookup(url: str, _api_key: str, submit: bool):
    return vt.check_url(url, _api_key, submit_if_missing=submit)


def set_example(url: str):          # runs BEFORE widgets are created -> safe
    st.session_state.url_input = url
    st.session_state.auto_run = True


def combine(p: float, vt_res: dict | None):
    """Return (level 0/1/2, explanation of sources)."""
    ml = 2 if p >= 0.75 else 1 if p >= 0.40 else 0
    vt_level = None
    if vt_res and vt_res.get("status") == "done":
        bad, sus = vt_res["stats"].get("malicious", 0), vt_res["stats"].get("suspicious", 0)
        vt_level = 2 if bad >= 3 else 1 if (bad + sus) >= 1 else 0
    level = ml if vt_level is None else max(ml, vt_level)
    note = ""
    if vt_level is not None and vt_level != ml:
        note = ("VirusTotal and the ML model disagree – the more cautious result is shown. "
                "Brand-new phishing pages are often not yet in VirusTotal.") if ml > vt_level else \
               "Security vendors flag this URL even though the ML model found few lexical red flags."
    return level, note


VERDICTS = {
    2: ("🚨 PHISHING / MALICIOUS", "High risk – do not open this link or enter any credentials.", "#ef4444"),
    1: ("⚠️ SUSPICIOUS", "Some warning signs found – verify the sender and the real domain before clicking.", "#f59e0b"),
    0: ("✅ LIKELY LEGITIMATE", "No strong signals of phishing – still be careful with unexpected links.", "#22c55e"),
}

# ---------- guard ----------
if not MODEL_PATH.exists():
    st.error("No trained model found. Run `python make_demo_dataset.py` and `python train.py` first.")
    st.stop()
model = load_model()

# ---------- sidebar ----------
with st.sidebar:
    st.header("⚙️ Settings")
    use_vt = st.toggle("Check with VirusTotal", value=True)
    typed_key = st.text_input("VirusTotal API key", type="password",
                              help="Or set VT_API_KEY in .streamlit/secrets.toml / environment variable.")
    submit_new = st.checkbox("Submit unknown URLs for scanning", value=True,
                             help="Submitted URLs become visible to the VirusTotal community. "
                                  "Disable for private links.")
    api_key = typed_key or get_secret_key()
    st.caption("🔑 Key loaded" if api_key else "🔑 No key – only the ML model will run")
    st.divider()
    st.subheader("🤖 Model")
    if META_PATH.exists():
        meta = json.loads(META_PATH.read_text())
        st.write(f"**{meta['best_model']}**")
        st.caption(f"Dataset: `{meta['dataset']}` · {meta['n_train']} train / {meta['n_test']} test")
        st.dataframe(pd.DataFrame(meta["metrics"]).T, width="stretch")
    st.warning("Estimates only – never your only line of defence.")

# ---------- header ----------
st.markdown("""<div class="hero"><h1>🛡️ Phishing URL Detector</h1>
<p>Supervised ML on URL features, cross-checked with 70+ security engines on VirusTotal.
The ML analysis never visits the page.</p></div>""", unsafe_allow_html=True)

with st.form("analyse", border=False):
    c_in, c_btn = st.columns([5, 1], vertical_alignment="bottom")
    url = c_in.text_input("URL to inspect", key="url_input",
                          placeholder="https://example.com/login?verify=account")
    submitted = c_btn.form_submit_button("🔍 Analyse", type="primary", width="stretch")

st.caption("Try an example:")
ex_cols = st.columns(len(EXAMPLES))
for col, (label, val) in zip(ex_cols, EXAMPLES.items()):
    col.button(label, on_click=set_example, args=(val,), width="stretch")

run = submitted or st.session_state.pop("auto_run", False)

if not run:
    st.info("Paste a URL and press **Analyse** (or click an example).")
    st.stop()
if not url.strip():
    st.warning("Please enter a URL.")
    st.stop()

# ---------- analysis ----------
clean_url = normalize(url)
feats = extract_features(clean_url)
p = float(model.predict_proba(pd.DataFrame([feats])[FEATURE_NAMES])[0, 1])

vt_res, vt_err = None, None
if use_vt:
    if not api_key:
        vt_err = "Add a VirusTotal API key in the sidebar to enable this check."
    else:
        with st.spinner("Querying VirusTotal…"):
            try:
                vt_res = vt_lookup(clean_url, api_key, submit_new)
            except vt.VTError as e:
                vt_err = str(e)
            except Exception as e:  # never let a VirusTotal problem crash the app
                vt_err = f"Unexpected VirusTotal error: {type(e).__name__}: {e}"

level, note = combine(p, vt_res)
title, msg, color = VERDICTS[level]

st.markdown(f'<div class="urlbox">{clean_url}</div>', unsafe_allow_html=True)
st.markdown(f'<div class="verdict v-{level}"><h2>{title}</h2><p>{msg}</p></div>', unsafe_allow_html=True)
if note:
    st.caption(f"ℹ️ {note}")

m1, m2, m3 = st.columns(3)
m1.metric("🤖 ML phishing probability", f"{p:.1%}")
if vt_res and vt_res.get("status") == "done":
    bad = vt_res["stats"].get("malicious", 0) + vt_res["stats"].get("suspicious", 0)
    m2.metric("🧪 VirusTotal detections", f"{bad} / {vt_res['total']}")
else:
    m2.metric("🧪 VirusTotal detections", "—")
m3.metric("Final risk level", ["Low", "Medium", "High"][level])
st.markdown(f'<div class="bar"><div style="width:{p*100:.0f}%;background:{color}"></div></div>',
            unsafe_allow_html=True)

tab_why, tab_vt, tab_feat = st.tabs(["🔎 Why this verdict", "🧪 VirusTotal", "⚙️ Features & model"])

with tab_why:
    for lvl, text in explain(feats):
        st.markdown(("🟢 " if lvl == "ok" else "🔴 ") + text)

with tab_vt:
    if vt_err:
        st.warning(vt_err)
    elif vt_res is None:
        st.info("VirusTotal check is turned off.")
    elif vt_res["status"] == "unknown":
        st.info("VirusTotal has never scanned this URL (submission disabled).")
    elif vt_res["status"] == "pending":
        st.info("Scan submitted but not finished yet – check again in a moment.")
        st.link_button("Open on VirusTotal", vt_res["link"])
    else:
        s = vt_res["stats"]
        a, b, c, d = st.columns(4)
        a.metric("Malicious", s.get("malicious", 0))
        b.metric("Suspicious", s.get("suspicious", 0))
        c.metric("Harmless", s.get("harmless", 0))
        d.metric("Undetected", s.get("undetected", 0))
        if vt_res.get("last_analysis_date"):
            st.caption("Last scanned: " + datetime.fromtimestamp(vt_res["last_analysis_date"]).strftime("%Y-%m-%d %H:%M"))
        if vt_res.get("title"):
            st.write(f"**Page title:** {vt_res['title']}")
        if vt_res.get("categories"):
            st.markdown("".join(f'<span class="chip">{c}</span>' for c in vt_res["categories"]),
                        unsafe_allow_html=True)
        if vt_res["flagged"]:
            st.markdown("**Engines that flagged this URL**")
            st.dataframe(pd.DataFrame(vt_res["flagged"]), hide_index=True, width="stretch")
        else:
            st.success("No engine flagged this URL.")
        st.link_button("Open full report on VirusTotal ↗", vt_res["link"])

with tab_feat:
    left, right = st.columns(2)
    left.dataframe(pd.DataFrame({"feature": FEATURE_NAMES,
                                 "value": [round(feats[f], 3) for f in FEATURE_NAMES]}),
                   hide_index=True, width="stretch", height=420)
    if hasattr(model, "feature_importances_"):
        right.markdown("**Top feature importances (model-wide)**")
        right.bar_chart(pd.Series(model.feature_importances_, index=FEATURE_NAMES)
                        .sort_values(ascending=False).head(10), horizontal=True)
