"""Train and compare supervised classifiers on a labelled URL dataset.

Usage:
    python train.py --data data/demo_urls.csv --url-col url --label-col label
Label convention: 1 = phishing, 0 = legitimate.
(If your dataset uses 'bad'/'good' or 'phishing'/'legitimate', they are mapped automatically.)
"""
import argparse
import json
import joblib
import pandas as pd
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, f1_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from features import FEATURE_NAMES, extract_features

POS = {"1", "phishing", "bad", "malicious", "defacement", "malware", "true"}


def load(path, url_col, label_col):
    df = pd.read_csv(path).dropna(subset=[url_col, label_col]).drop_duplicates(subset=[url_col])
    y = df[label_col].astype(str).str.lower().isin(POS).astype(int)
    return df[url_col].astype(str), y


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/demo_urls.csv")
    ap.add_argument("--url-col", default="url")
    ap.add_argument("--label-col", default="label")
    a = ap.parse_args()

    urls, y = load(a.data, a.url_col, a.label_col)
    X = pd.DataFrame([extract_features(u) for u in urls])[FEATURE_NAMES]
    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)

    candidates = {
        "Logistic Regression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000)),
        "Random Forest": RandomForestClassifier(n_estimators=300, n_jobs=-1, random_state=42),
        "Gradient Boosting": GradientBoostingClassifier(random_state=42),
    }
    results, best_name, best_f1, best_model = {}, None, -1, None
    for name, model in candidates.items():
        model.fit(X_tr, y_tr)
        pred, proba = model.predict(X_te), model.predict_proba(X_te)[:, 1]
        f1 = f1_score(y_te, pred)
        results[name] = {"f1": round(f1, 4), "roc_auc": round(roc_auc_score(y_te, proba), 4)}
        print(f"\n=== {name} ===")
        print(classification_report(y_te, pred, target_names=["legit", "phishing"], digits=4))
        print("Confusion matrix:\n", confusion_matrix(y_te, pred))
        if f1 >= best_f1:
            best_name, best_f1, best_model = name, f1, model

    joblib.dump(best_model, "models/phishing_model.joblib")
    meta = {"best_model": best_name, "metrics": results, "n_train": len(X_tr),
            "n_test": len(X_te), "dataset": a.data, "features": FEATURE_NAMES}
    json.dump(meta, open("models/metadata.json", "w"), indent=2)
    print(f"\nSaved best model: {best_name} -> models/phishing_model.joblib")


if __name__ == "__main__":
    main()
