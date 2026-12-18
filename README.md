# 🛡️ AI-Based Phishing Website Detector

A complete, professional, ready-to-run machine learning project that detects phishing websites by analyzing URL structure and features. Built with **Python (Flask)** backend, **scikit-learn** Random Forest model, and a modern responsive frontend.

---

## 🚀 Quick Start

### 1. Prerequisites
Make sure you have **Python 3.8+** installed.

### 2. Install Dependencies
```bash
cd ai-phishing-detector
pip install -r requirements.txt
```

### 3. Train the Model
```bash
python train_model.py
```
This generates `data/sample_urls.csv`, trains a Random Forest classifier, and saves:
- `model/phishing_model.pkl`
- `model/feature_order.txt`

### 4. Run the Web App
```bash
python app.py
```
Open your browser at: **http://127.0.0.1:5000**

---

## 📁 Project Structure

```
ai-phishing-detector/
├── app.py                 # Flask web application
├── train_model.py         # Model training script
├── feature_extractor.py   # URL feature extraction logic
├── requirements.txt       # Python dependencies
├── README.md              # This file
├── model/                 # Trained model artifacts (generated)
│   ├── phishing_model.pkl
│   └── feature_order.txt
├── data/                  # Dataset
│   └── sample_urls.csv    # Sample labeled URLs
├── static/
│   ├── css/style.css      # Modern professional stylesheet
│   └── js/script.js       # Frontend interactivity
└── templates/
    ├── index.html         # Landing / scan page
    └── result.html        # Scan result page
```

---

## 🔍 How It Works

1. **Feature Extraction** – The system extracts 20+ features from any URL:
   - URL / domain / path length
   - Presence of `@`, `-`, IP address, HTTPS
   - Subdomain count and depth
   - Suspicious keywords (verify, secure, login, etc.)
   - URL shortening service detection
   - Digit ratio in domain name
   - TLD length

2. **Classification** – A trained `RandomForestClassifier` predicts whether the URL is **Legitimate** or **Phishing**, with a confidence score.

3. **Visualization** – The frontend shows a verdict badge, confidence bar, and detailed technical feature breakdown.

---

## 🌐 API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | Home page with URL scanner |
| `/scan` | POST | Form-based URL scan (returns HTML result) |
| `/api/scan` | POST | JSON API: `{"url": "https://..."}` → JSON result |
| `/health` | GET | Health check (`{"status": "ok"}`) |

### Example API Call
```bash
curl -X POST http://127.0.0.1:5000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"url": "http://secure-account-verify.com/webscr"}'
```

### Example Response
```json
{
  "url": "http://secure-account-verify.com/webscr",
  "is_phishing": true,
  "label": "Phishing",
  "confidence": 96.5,
  "probabilities": { "legitimate": 0.035, "phishing": 0.965 },
  "features": { ... }
}
```

---

## 🎨 Frontend Features

- **Modern glassmorphism design** with gradient background
- **Responsive layout** – works on mobile, tablet, and desktop
- **Real-time AJAX scanning** via `/api/scan`
- **Confidence progress bar** with color-coded verdicts
- **Technical feature table** for transparency
- **Safety tips sidebar**
- Smooth animations and toast notifications

---

## 🛠️ Customization

### Retrain with your own dataset
Replace `data/sample_urls.csv` with your own CSV containing two columns: `url` and `label` (0 = legitimate, 1 = phishing), then run:
```bash
python train_model.py
```

### Adjust the model
Edit `train_model.py` to swap `RandomForestClassifier` for any scikit-learn classifier (e.g., `XGBClassifier`, `LogisticRegression`, `SVC`).

---

## ⚠️ Disclaimer

This project is for **educational and demonstration purposes**. The sample model is trained on synthetic data and should not be used as the sole security measure in production. For production use, train on real-world labeled phishing datasets and integrate with threat intelligence feeds.

---

## 📄 License

MIT License
## Additional scan details (updated)
The result page now separates the model's estimated legitimacy score from its phishing probability. It also attempts a DNS lookup to display public IP address(es), checks the HTTP response, and follows up to five HTTP(S) redirects to detect an HTTP-to-HTTPS redirect. Requests to hosts that resolve only to non-public IP addresses are blocked during the connection check.

**Important:** The AI score is a model estimate, not a verified safety rating. HTTPS only encrypts the connection; it does not prove a website is legitimate. Network checks may show unavailable when a domain cannot be resolved, a site blocks requests, or the scan machine has no internet connection.
