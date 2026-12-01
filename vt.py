"""Minimal VirusTotal API v3 client for URL reputation.

Flow: look the URL up by its ID; if VirusTotal has never seen it, submit it
for scanning and poll the analysis for a few seconds.
Free public API limits: 4 requests/minute, 500/day.
"""
import base64
import time

import requests

API = "https://www.virustotal.com/api/v3"


class VTError(Exception):
    """Readable error that can be shown directly to the user."""


def url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().strip("=")


def _json(resp: requests.Response) -> dict:
    try:
        data = resp.json()
        return data if isinstance(data, dict) else {}
    except ValueError:
        return {}


def _error_text(resp: requests.Response) -> str:
    err = _json(resp).get("error", {})
    code, msg = err.get("code"), err.get("message")
    return f"{code}: {msg}" if code and msg else (msg or code or resp.text[:200] or "no details")


def _check(resp: requests.Response, allow_404: bool = False):
    """Raise a readable VTError for any non-successful response."""
    if resp.status_code < 400 or (allow_404 and resp.status_code == 404):
        return
    if resp.status_code == 401:
        raise VTError("Invalid VirusTotal API key.")
    if resp.status_code == 403:
        raise VTError(f"VirusTotal denied access ({_error_text(resp)}).")
    if resp.status_code == 429:
        raise VTError("VirusTotal rate limit reached (free tier: 4 req/min, 500/day). Try again shortly.")
    if resp.status_code >= 500:
        raise VTError(f"VirusTotal server error ({resp.status_code}).")
    raise VTError(f"VirusTotal rejected the request ({resp.status_code} – {_error_text(resp)}).")


def _parse(obj: dict) -> dict:
    attrs = obj.get("attributes", {})
    results = attrs.get("last_analysis_results", {})
    flagged = [
        {"engine": eng, "category": r.get("category"), "result": r.get("result")}
        for eng, r in results.items()
        if r.get("category") in ("malicious", "suspicious")
    ]
    flagged.sort(key=lambda x: (x["category"] != "malicious", x["engine"].lower()))
    stats = attrs.get("last_analysis_stats", {})
    return {
        "status": "done",
        "stats": stats,
        "total": sum(stats.values()),
        "flagged": flagged,
        "reputation": attrs.get("reputation"),
        "title": attrs.get("title"),
        "categories": sorted(set((attrs.get("categories") or {}).values())),
        "last_analysis_date": attrs.get("last_analysis_date"),
        "link": f"https://www.virustotal.com/gui/url/{obj.get('id')}",
    }


def check_url(url: str, api_key: str, submit_if_missing: bool = True, max_wait: int = 25) -> dict:
    if not api_key:
        raise VTError("No VirusTotal API key provided.")
    headers = {"x-apikey": api_key}
    uid = url_id(url)
    try:
        r = requests.get(f"{API}/urls/{uid}", headers=headers, timeout=15)
        _check(r, allow_404=True)
        if r.status_code == 200:
            return _parse(_json(r).get("data", {}))
        if not submit_if_missing:
            return {"status": "unknown"}

        # Never seen before -> submit for scanning
        sub = requests.post(f"{API}/urls", headers=headers, data={"url": url}, timeout=15)
        _check(sub)
        analysis_id = _json(sub).get("data", {}).get("id")
        if not analysis_id:
            raise VTError("VirusTotal accepted the URL but returned no analysis ID.")
        waited = 0
        while waited < max_wait:
            time.sleep(3)
            waited += 3
            a = requests.get(f"{API}/analyses/{analysis_id}", headers=headers, timeout=15)
            _check(a)
            status = _json(a).get("data", {}).get("attributes", {}).get("status")
            if status == "completed":
                r = requests.get(f"{API}/urls/{uid}", headers=headers, timeout=15)
                _check(r, allow_404=True)
                if r.status_code == 200:
                    return _parse(_json(r).get("data", {}))
                break
        return {"status": "pending", "link": f"https://www.virustotal.com/gui/url/{uid}"}
    except requests.Timeout:
        raise VTError("VirusTotal request timed out.")
    except requests.ConnectionError:
        raise VTError("Could not reach VirusTotal (network problem).")
