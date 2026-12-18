/* ==========================================================================
   AI-Based Phishing Website Detector - Frontend Scripts
   ========================================================================== */

document.addEventListener("DOMContentLoaded", () => {
    initForm();
    initAnimations();
    initRealTimeValidation();
});

function initForm() {
    const form = document.getElementById("scanForm");
    const urlInput = document.getElementById("urlInput");
    const btn = document.getElementById("scanBtn");
    if (!form) return;

    // FIX 1: Blur par https:// lagana band kiya - ab khud se nahi aayega
    // Kuch nahi karna, user jo likhega wohi rahega

    // FIX 2: Form ko normal submit hone diya taake /scan -> /result next page par jaye
    // Pehle yahan e.preventDefault() + fetch tha, jo result ko rok deta tha
    form.addEventListener("submit", (e) => {
        const url = urlInput.value.trim();
        if (!url) {
            e.preventDefault();
            showMessage("Please enter a URL", "error");
            return;
        }
        // Normal submit hone do - Flask /scan par le jayega aur /result kholega
        const btnText = btn.querySelector(".btn-text");
        const btnLoader = btn.querySelector(".btn-loader");
        if (btnText && btnLoader) {
            btn.disabled = true;
            btnText.style.display = "none";
            btnLoader.style.display = "inline-block";
        }
    });
}

function setLoading(loading) {
    const btn = document.getElementById("scanBtn");
    const btnText = btn.querySelector(".btn-text");
    const btnLoader = btn.querySelector(".btn-loader");
    const urlInput = document.getElementById("urlInput");

    if (loading) {
        btn.disabled = true;
        btnText.style.display = "none";
        btnLoader.style.display = "inline-block";
        urlInput.disabled = true;
    } else {
        btn.disabled = false;
        btnText.style.display = "inline";
        btnLoader.style.display = "none";
        urlInput.disabled = false;
    }
}

function initRealTimeValidation() {
    const urlInput = document.getElementById("urlInput");
    if (!urlInput) return;

    let debounceTimer;
    urlInput.addEventListener("input", (e) => {
        clearTimeout(debounceTimer);
        const val = e.target.value.trim();
        if (!val) return;

        // FIX 3: Type karte hue https:// lagana band kiya
        // Pehle yahan har input par https:// lag jata tha

        debounceTimer = setTimeout(async () => {
            const url = e.target.value.trim();
            if (url.length < 10) return;
            try {
                const response = await fetch("/api/scan", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ url }),
                });
                if (response.ok) {
                    const data = await response.json();
                    showToastMini(data);
                }
            } catch (err) {
                // Silently fail for real-time validation
            }
        }, 1500);
    });
}

function showToastMini(data) {
    const existing = document.querySelector(".mini-toast");
    if (existing) existing.remove();

    const isPhishing = data.is_phishing;
    const icon = isPhishing ? "⚠️" : "✅";
    const color = isPhishing ? "#ef4444" : "#22c55e";
    const label = isPhishing ? "PHISHING" : "LEGITIMATE";

    const toast = document.createElement("div");
    toast.className = "mini-toast";
    toast.style.cssText = `
        position: fixed;
        top: 20px;
        left: 50%;
        transform: translateX(-50%);
        padding: 1rem 1.5rem;
        border-radius: 12px;
        background: rgba(15, 23, 42, 0.95);
        border: 1px solid ${color}33;
        color: #fff;
        font-weight: 600;
        display: flex;
        align-items: center;
        gap: 0.75rem;
        z-index: 1000;
        box-shadow: 0 20px 40px -10px rgba(0, 0, 0, 0.6);
        backdrop-filter: blur(12px);
        animation: slideDown 0.4s cubic-bezier(0.4, 0, 0.2, 1);
    `;
    toast.innerHTML = `
        <div style="font-size: 1.5rem;">${icon}</div>
        <div>
            <div style="font-size: 0.875rem; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.05em;">${label}</div>
            <div style="font-size: 0.95rem; font-weight: 700;">${data.url}</div>
        </div>
        <div style="font-size: 0.875rem; color: ${color}; font-weight: 700;">
            ${isPhishing ? data.phishing_probability + "% risk" : data.legitimacy_score + "% safe"}
        </div>
    `;
    document.body.appendChild(toast);
    setTimeout(() => {
        toast.style.animation = "slideUp 0.3s ease forwards";
        setTimeout(() => toast.remove(), 300);
    }, 4000);
}

// FIX 4: Ye function pehle toota hua tha, iski opening line missing thi - ab poora kiya
function showResult(data) {
    const prev = document.getElementById("scanResult");
    if (prev) prev.remove();

    const isPhishing = data.is_phishing;
    const badgeClass = isPhishing ? "badge-phishing" : "badge-legitimate";
    const icon = isPhishing ? "⚠️" : "✅";
    const iconColor = isPhishing ? "#ef4444" : "#10b981";
    const barClass = isPhishing ? "confidence-phishing" : "confidence-legitimate";

    const resultHTML = `
        <section class="result-page" id="scanResult">
            <div class="container">
                <div class="result-header">
                    <h1>Scan Complete</h1>
                    <div class="url-display">${escapeHtml(data.url)}</div>
                </div>
                <div class="result-grid">
                    <div class="result-main">
                        <div class="verdict-card ${isPhishing ? "verdict-phishing" : "verdict-legitimate"}">
                            <div class="verdict-icon" style="background:${iconColor}22; color:${iconColor}; box-shadow: 0 0 0 10px ${iconColor}33, 0 0 30px ${iconColor}40;">
                                ${icon}
                            </div>
                            <h2>${data.label} Website</h2>
                            <div class="confidence">
                                ${isPhishing ? "Phishing Risk" : "AI Legitimacy Estimate"}: <strong>${isPhishing ? data.phishing_probability : data.legitimacy_score}%</strong>
                            </div>
                            <div class="confidence-bar ${barClass}">
                                <div class="confidence-fill" style="width: ${isPhishing ? data.phishing_probability : data.legitimacy_score}%;"></div>
                            </div>
                            <div class="feature-row" style="margin-top: 1rem; border: none;">
                                <span class="label">Confidence</span><strong>${data.confidence}%</strong>
                            </div>
                            <p style="margin-top:1rem; color:var(--text-light); font-size:0.95rem;">
                                ${isPhishing
                                    ? "This URL shows characteristics commonly associated with phishing websites. Proceed with extreme caution."
                                    : "This URL appears to be legitimate based on our AI analysis."
                                }
                            </p>
                        </div>
                        <div class="details-card">
                            <h3>🔍 Technical Analysis</h3>
                            ${renderFeatures(data.features)}
                        </div>
                    </div>
                    <aside class="sidebar">
                        <div class="info-card">
                            <h3>⚡ Quick Actions</h3>
                            <ul>
                                <li><strong>URL:</strong> ${escapeHtml(data.url)}</li>
                                <li><strong>Status:</strong> <span class="badge ${badgeClass}">${data.label}</span></li>
                                <li><strong>Confidence:</strong> ${data.confidence}%</li>
                                <li><strong>Legitimacy:</strong> ${data.legitimacy_score}%</li>
                                <li><strong>Phishing Risk:</strong> ${data.phishing_probability}%</li>
                                <li><strong>IP address:</strong> ${data.connection.ip_address}</li>
                            </ul>
                        </div>
                        <div class="info-card">
                            <h3>🛡️ Safety Tips</h3>
                            <ul>
                                <li>Never enter passwords on suspicious sites</li>
                                <li>Check the domain spelling carefully</li>
                                <li>Look for HTTPS and a valid padlock icon</li>
                                <li>Hover over links to see the real destination</li>
                            </ul>
                        </div>
                        <button class="btn btn-outline" style="width:100%; margin-top:0.5rem;" onclick="window.location.href='/'">
                            Scan Another URL
                        </button>
                    </aside>
                </div>
            </div>
        </section>
    `;
    document.querySelector("main")?.insertAdjacentHTML("afterend", resultHTML);
    document.getElementById("scanResult")?.scrollIntoView({ behavior: "smooth" });
}

function renderFeatures(features) {
    if (!features) return "<p>No feature data available.</p>";
    const rows = [
        { label: "URL Length", value: features.url_length },
        { label: "Domain Length", value: features.domain_length },
        { label: "Has HTTPS", value: features.has_https ? "Yes" : "No" },
        { label: "Has @ Symbol", value: features.has_at_symbol ? "Yes" : "No" },
        { label: "Has IP Address", value: features.has_ip_address ? "Yes" : "No" },
        { label: "Subdomain Count", value: features.subdomain_count },
        { label: "Suspicious Keywords", value: features.suspicious_keyword_count },
        { label: "Is URL Shortened", value: features.is_shortened ? "Yes" : "No" },
        { label: "Digit Ratio (Domain)", value: features.digit_ratio_domain.toFixed(2) },
        { label: "TLD Length", value: features.tld_length },
        { label: "Known Brand", value: features.is_known_brand ? "Yes" : "No" },
        { label: "Typosquat Detected", value: features.is_close_typosquat ? "Yes" : "No" },
        { label: "Min Edit Distance", value: features.min_edit_distance_to_brand },
        { label: "Domain Entropy", value: features.domain_entropy },
    ];
    return rows.map((r) => `
            <div class="feature-row">
                <span class="label">${r.label}</span>
                <span class="value">${r.value}</span>
            </div>
        `).join("");
}

function showMessage(text, type) {
    const existing = document.querySelector(".toast");
    if (existing) existing.remove();
    const toast = document.createElement("div");
    toast.className = `toast ${type === "error" ? "bg-danger" : "bg-success"}`;
    toast.style.cssText = `
        position: fixed;
        top: 20px;
        right: 20px;
        padding: 1rem 1.5rem;
        border-radius: 12px;
        background: ${type === "error" ? "#ef4444" : "#22c55e"};
        color: #fff;
        font-weight: 600;
        z-index: 1000;
        box-shadow: 0 20px 40px -10px rgba(0, 0, 0, 0.5);
        animation: slideDown 0.4s cubic-bezier(0.4, 0, 0.2, 1);
    `;
    toast.textContent = text;
    document.body.appendChild(toast);
    setTimeout(() => {
        toast.style.opacity = "0";
        setTimeout(() => toast.remove(), 300);
    }, 3500);
}

function escapeHtml(text) {
    if (!text) return "";
    const div = document.createElement("div");
    div.textContent = text;
    return div.innerHTML;
}

function initAnimations() {
    const observer = new IntersectionObserver(
        (entries) => {
            entries.forEach((entry) => {
                if (entry.isIntersecting) {
                    entry.target.style.opacity = "1";
                    entry.target.style.transform = "translateY(0)";
                }
            });
        },
        { threshold: 0.1 }
    );
    document.querySelectorAll(".feature-card, .step").forEach((el) => {
        el.style.opacity = "0";
        el.style.transform = "translateY(20px)";
        el.style.transition = "all 0.6s ease";
        observer.observe(el);
    });
}