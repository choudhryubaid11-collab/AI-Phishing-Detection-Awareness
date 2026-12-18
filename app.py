import os
import ipaddress
import socket
import re
import difflib
from urllib.parse import urlparse, urljoin

import joblib
import numpy as np
import requests
from flask import Flask, render_template, request, jsonify, redirect, url_for, session
from feature_extractor import extract_features, features_to_vector, KNOWN_BRANDS

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "change-this-development-secret")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "model", "phishing_model.pkl")
FEATURE_ORDER_PATH = os.path.join(BASE_DIR, "model", "feature_order.txt")
model = None
feature_order = []

def load_model():
    global model, feature_order
    if os.path.exists(MODEL_PATH) and os.path.exists(FEATURE_ORDER_PATH):
        model = joblib.load(MODEL_PATH)
        with open(FEATURE_ORDER_PATH, "r", encoding="utf-8") as f:
            feature_order = [line.strip() for line in f if line.strip()]
        print("Model loaded successfully.")
    else:
        print("Model not found. Using rule-based fallback.")

def normalize_url(value):
    value = (value or "").strip()
    if not value:
        raise ValueError("Please enter a URL.")
    check_value = value
    if not urlparse(check_value).scheme:
        check_value = "https://" + check_value
    parsed = urlparse(check_value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Enter a valid HTTP or HTTPS URL.")
    if parsed.username or parsed.password:
        raise ValueError("URLs with username/password not supported.")
    return check_value, value

def resolve_public_ip(hostname):
    try:
        literal = ipaddress.ip_address(hostname)
        addresses = [literal]
    except ValueError:
        try:
            records = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
            addresses = list({ipaddress.ip_address(item[4][0]) for item in records})
        except (socket.gaierror, ValueError, OSError):
            return [], "Could not resolve domain"
    public = [str(ip) for ip in addresses if ip.is_global]
    if not public:
        return [], "Host resolves only to non-public IP"
    return sorted(public), None

def inspect_connection(original_url, max_redirects=5):
    current = original_url
    original_scheme = urlparse(original_url).scheme.lower()
    info = {
        "ip_address": "Not available", "all_ips": [],
        "input_protocol": original_scheme.upper(),
        "final_url": original_url, "final_protocol": original_scheme.upper(),
        "https_redirect": False, "redirect_status": "Not checked",
        "connection_note": "", "redirect_count": 0,
    }
    try:
        for hop in range(max_redirects + 1):
            parsed = urlparse(current)
            ips, resolve_error = resolve_public_ip(parsed.hostname)
            if ips and hop == 0:
                info["all_ips"] = ips
                info["ip_address"] = ", ".join(ips)
            if resolve_error:
                info["connection_note"] = resolve_error
                info["redirect_status"] = "Could not verify"
                break
            try:
                http = requests.Session()
                http.trust_env = False
                response = http.get(current, allow_redirects=False, timeout=5, stream=True, headers={"User-Agent": "AI-PhishDetect/1.0"})
            except requests.RequestException as exc:
                info["connection_note"] = "Connection could not be verified: " + exc.__class__.__name__
                info["redirect_status"] = "Unreachable / timed out"
                break
            status = response.status_code
            location = response.headers.get("Location")
            response.close()
            info["redirect_status"] = str(status)
            if status not in (301, 302, 303, 307, 308) or not location:
                info["final_url"] = current
                info["final_protocol"] = parsed.scheme.upper()
                info["https_redirect"] = original_scheme == "http" and parsed.scheme == "https"
                info["connection_note"] = info["connection_note"] or "Connection response received."
                break
            if hop == max_redirects:
                info["connection_note"] = "Redirect limit reached"
                break
            next_url = urljoin(current, location)
            next_parsed = urlparse(next_url)
            if next_parsed.scheme not in ("http", "https") or not next_parsed.hostname:
                info["connection_note"] = "Redirect target not supported"
                break
            current = next_url
            info["redirect_count"] += 1
        info["final_url"] = current if info["redirect_count"] else info["final_url"]
        info["final_protocol"] = urlparse(info["final_url"]).scheme.upper()
        info["https_redirect"] = original_scheme == "http" and info["final_protocol"] == "HTTPS"
    except Exception as exc:
        info["connection_note"] = "Connection check failed: " + exc.__class__.__name__
    return info

def is_typosquat_domain(domain):
    domain = (domain or "").lower().strip()
    name = domain.split('.')[0] if '.' in domain else domain
    brands = ["google", "facebook", "youtube", "amazon", "apple", "microsoft", "netflix", "instagram", "twitter", "linkedin", "paypal", "whatsapp", "tiktok", "gmail", "yahoo", "binance", "openai", "chatgpt"]
    for brand in brands:
        if name == brand:
            return False, ""
        ratio = difflib.SequenceMatcher(None, name, brand).ratio()
        if ratio >= 0.80:
            return True, brand
        if brand in name and len(name) > len(brand) and len(name) <= len(brand) + 3:
            return True, brand
    return False, ""

def analyze_url(raw_url):
    url, display_url = normalize_url(raw_url)
    feats = extract_features(url)
    if model is not None and feature_order:
        X = np.array([features_to_vector(feats, feature_order)])
        prediction = int(model.predict(X)[0])
        phishing_probability = 0.0
        if hasattr(model, "predict_proba"):
            probabilities = model.predict_proba(X)[0]
            classes = list(model.classes_)
            phishing_probability = float(probabilities[classes.index(1)]) if 1 in classes else 0.0
        elif prediction == 1:
            phishing_probability = 100.0
    else:
        prediction = 1 if feats.get("is_close_typosquat") == 1 else 0
        phishing_probability = 0.95 if prediction == 1 else 0.05

    parsed = urlparse(url)
    domain = (feats.get("domain") or "").lower()
    if not domain:
        domain = (parsed.hostname or "").lower()
    is_known_brand = feats.get("is_known_brand", 0) == 1
    is_close_typosquat = feats.get("is_close_typosquat", 0) == 1
    scheme = parsed.scheme.lower()

    connection = inspect_connection(url)
    final_scheme = connection.get("final_protocol", scheme.upper()).lower()
    is_final_http = (final_scheme == "http")

    typosquat_found, real_brand = is_typosquat_domain(domain)
    if typosquat_found:
        phishing_probability = max(phishing_probability, 0.95)
        prediction = 1
        is_known_brand = False

    if not typosquat_found and is_known_brand and final_scheme == "https":
        phishing_probability = 0.0
        prediction = 0
    elif not typosquat_found and is_known_brand and is_final_http:
        phishing_probability = max(phishing_probability, 0.35)
        prediction = 0

    if is_close_typosquat:
        phishing_probability = max(phishing_probability, 0.95)
        prediction = 1
    if feats.get("brand_in_wrong_domain", 0) == 1 and not is_known_brand:
        phishing_probability = max(phishing_probability, 0.85)
        prediction = 1
    if feats.get("subdomain_impersonates_brand", 0) == 1:
        phishing_probability = max(phishing_probability, 0.80)
        prediction = 1

    # ===== NAYA FIX: free.iphone.com wala - 78% -> 95% =====
    url_lower = url.lower()
    suspicious_words = ["free", "gift", "winner", "win", "prize", "claim", "reward", "bonus", "cash", "lottery", "giveaway", "offer", "urgent", "verify", "suspended", "login"]
    # Brand wale lafz jo lalach ke liye use hote hain
    brand_words = ["iphone", "apple", "samsung", "google", "facebook", "amazon", "netflix", "paypal", "binance", "tesla", "ps5", "playstation"]
    found_words = [w for w in suspicious_words if w in url_lower]
    found_brands = [b for b in brand_words if b in url_lower]
    keyword_count = feats.get("suspicious_keyword_count", 0) or len(found_words)

    # 1. Sab se khatarnak: free + iphone jaisa combo = seedha 95%
    if len(found_words) >= 1 and len(found_brands) >= 1 and not is_known_brand:
        phishing_probability = max(phishing_probability, 0.95)
        prediction = 1
    # 2. 2 ya zyada suspicious lafz = 92%
    elif len(found_words) >= 2 and not is_known_brand:
        phishing_probability = max(phishing_probability, 0.92)
        prediction = 1
    # 3. 1 suspicious lafz + HTTP = 90% (pehle 78% tha, ab 90% kar diya)
    elif len(found_words) >= 1 and is_final_http and not is_known_brand:
        phishing_probability = max(phishing_probability, 0.90)
        prediction = 1
    # 4. 1 suspicious lafz + HTTPS bhi = 85%
    elif len(found_words) >= 1 and not is_known_brand:
        phishing_probability = max(phishing_probability, 0.85)
        prediction = 1
    elif keyword_count >= 2 and not is_known_brand:
        phishing_probability = max(phishing_probability, 0.85)
        prediction = 1

    if is_final_http and not is_known_brand and not typosquat_found:
        phishing_probability = max(phishing_probability, 0.35)

    if phishing_probability >= 0.50:
        prediction = 1
    elif not is_known_brand and phishing_probability >= 0.40:
        prediction = 1

    phishing_probability = round(max(0.0, min(100.0, phishing_probability * 100)), 2)
    legitimacy_score = round(100.0 - phishing_probability, 2)
    is_phishing = prediction == 1

    security_warning = ""
    if is_final_http:
        security_warning = "WARNING: This site uses HTTP - Insecure Connection. Your data is NOT encrypted. Do NOT enter password."
    if typosquat_found:
        security_warning = f"WARNING: This looks like a fake copy of {real_brand}. Do NOT enter password."

    return {
        "url": display_url, "is_phishing": is_phishing,
        "label": "Phishing" if is_phishing else "Legitimate",
        "confidence": round(max(phishing_probability, legitimacy_score), 2),
        "legitimacy_score": legitimacy_score,
        "phishing_probability": phishing_probability,
        "is_insecure_http": is_final_http,
        "security_warning": security_warning,
        "features": feats, "connection": connection,
    }

load_model()

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/scan", methods=["POST"])
def scan():
    try:
        result = analyze_url(request.form.get("url", ""))
    except ValueError as exc:
        return render_template("result.html", error=str(exc))
    session["result"] = result
    return redirect(url_for("result"))

@app.route("/result")
def result():
    data = session.get("result")
    if not data:
        return redirect(url_for("index"))
    return render_template("result.html", **data)

@app.route("/api/scan", methods=["POST"])
def api_scan():
    data = request.get_json(silent=True) or {}
    try:
        result = analyze_url(data.get("url", ""))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(result)

@app.route("/health")
def health():
    return jsonify({"status": "ok", "model_loaded": model is not None})

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)