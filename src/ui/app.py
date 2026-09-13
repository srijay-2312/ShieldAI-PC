import sys
import re
import ipaddress
import joblib
import numpy as np
import onnxruntime as ort

from pathlib import Path
from urllib.parse import urlparse


# ============================================================
# PROJECT PATH
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(
    0,
    str(PROJECT_ROOT)
)


# ============================================================
# LOCAL IMPORTS
# ============================================================

from transformers import AutoTokenizer
from src.inference.security_assistant import SecurityAssistant

from PySide6.QtCore import Qt
from PySide6.QtGui import QPalette, QColor
from PySide6.QtWidgets import (
    QApplication,
    QMainWindow,
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QTextEdit,
    QLineEdit,
    QPushButton,
    QFrame,
    QProgressBar,
    QStackedWidget,
)


# ============================================================
# MODEL PATHS
# ============================================================

MODEL_DIR = PROJECT_ROOT / "models" / "distilbert-phishing-v2-onnx"

MODEL_PATH = MODEL_DIR / "model.onnx"

URL_MODEL_PATH = PROJECT_ROOT / "models" / "url_classifier.pkl"


# ============================================================
# PHISHING MESSAGE DETECTOR
# ============================================================

class PhishingDetector:

    def __init__(self):

        print("Loading ShieldAI phishing model...")

        self.tokenizer = AutoTokenizer.from_pretrained(
            MODEL_DIR
        )

        self.session = ort.InferenceSession(
            str(MODEL_PATH),
            providers=["CPUExecutionProvider"]
        )

        print("Phishing model loaded successfully.")

    @staticmethod
    def softmax(logits):

        logits = logits - np.max(logits)

        exp = np.exp(logits)

        return exp / np.sum(exp)

    def predict(self, text):

        inputs = self.tokenizer(
            text,
            padding="max_length",
            truncation=True,
            max_length=128,
            return_tensors="np"
        )

        ort_inputs = {
            "input_ids": inputs["input_ids"].astype(np.int64),
            "attention_mask": inputs["attention_mask"].astype(np.int64),
        }

        logits = self.session.run(
            None,
            ort_inputs
        )[0][0]

        probabilities = self.softmax(
            logits
        )

        safe_probability = float(
            probabilities[0]
        )

        phishing_probability = float(
            probabilities[1]
        )

        if phishing_probability >= 0.75:

            status = "PHISHING"
            risk = "High Risk"

        elif phishing_probability >= 0.50:

            status = "SUSPICIOUS"
            risk = "Medium Risk"

        else:

            status = "SAFE"
            risk = "Low Risk"

        return {
            "status": status,
            "risk": risk,
            "safe_probability": safe_probability,
            "phishing_probability": phishing_probability
        }


# ============================================================
# URL HEURISTIC ANALYZER
# ============================================================

class URLAnalyzer:

    SUSPICIOUS_WORDS = [
        "login",
        "verify",
        "verification",
        "secure",
        "account",
        "update",
        "bank",
        "wallet",
        "password",
        "signin",
        "confirm",
        "billing",
        "payment",
        "support",
        "recover",
        "unlock",
        "suspended",
        "urgent",
        "free",
        "prize",
        "bonus"
    ]

    URL_SHORTENERS = [
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "cutt.ly"
    ]

    SUSPICIOUS_TLDS = [
        ".xyz",
        ".top",
        ".click",
        ".link",
        ".work",
        ".support",
        ".buzz",
        ".rest",
        ".fit"
    ]

    def is_ip_address(self, hostname):

        try:

            ipaddress.ip_address(
                hostname
            )

            return True

        except ValueError:

            return False

    def analyze(self, url):

        original_url = url.strip()

        if not original_url:

            return None

        if not original_url.startswith(
            ("http://", "https://")
        ):

            normalized_url = (
                "http://" + original_url
            )

        else:

            normalized_url = original_url

        parsed = urlparse(
            normalized_url
        )

        hostname = parsed.hostname or ""

        hostname_lower = hostname.lower()

        url_lower = normalized_url.lower()

        score = 0

        reasons = []

        # ----------------------------------------------------
        # HTTPS
        # ----------------------------------------------------

        if parsed.scheme != "https":

            score += 15

            reasons.append(
                "URL does not use HTTPS."
            )

        # ----------------------------------------------------
        # IP ADDRESS
        # ----------------------------------------------------

        if self.is_ip_address(
            hostname
        ):

            score += 30

            reasons.append(
                "URL uses an IP address instead of a normal domain."
            )

        # ----------------------------------------------------
        # URL LENGTH
        # ----------------------------------------------------

        if len(normalized_url) > 100:

            score += 15

            reasons.append(
                "URL is unusually long."
            )

        elif len(normalized_url) > 70:

            score += 8

            reasons.append(
                "URL is relatively long."
            )

        # ----------------------------------------------------
        # @ CHARACTER
        # ----------------------------------------------------

        if "@" in normalized_url:

            score += 20

            reasons.append(
                "URL contains '@', which may hide the real destination."
            )

        # ----------------------------------------------------
        # SUBDOMAINS
        # ----------------------------------------------------

        dot_count = hostname.count(".")

        if dot_count >= 4:

            score += 15

            reasons.append(
                "Domain contains many subdomains."
            )

        elif dot_count == 3:

            score += 7

            reasons.append(
                "Domain contains several subdomains."
            )

        # ----------------------------------------------------
        # HYPHENS
        # ----------------------------------------------------

        hyphen_count = hostname.count("-")

        if hyphen_count >= 3:

            score += 10

            reasons.append(
                "Domain contains multiple hyphens."
            )

        # ----------------------------------------------------
        # SUSPICIOUS KEYWORDS
        # ----------------------------------------------------

        matched_words = []

        for word in self.SUSPICIOUS_WORDS:

            if word in url_lower:

                matched_words.append(
                    word
                )

        if matched_words:

            keyword_score = min(
                len(matched_words) * 4,
                20
            )

            score += keyword_score

            reasons.append(
                "Suspicious keywords detected: "
                + ", ".join(matched_words[:5])
                + "."
            )

        # ----------------------------------------------------
        # URL SHORTENERS
        # ----------------------------------------------------

        if hostname_lower in self.URL_SHORTENERS:

            score += 20

            reasons.append(
                "URL uses a shortening service that hides the final destination."
            )

        # ----------------------------------------------------
        # SUSPICIOUS TLD
        # ----------------------------------------------------

        for tld in self.SUSPICIOUS_TLDS:

            if hostname_lower.endswith(
                tld
            ):

                score += 12

                reasons.append(
                    f"Domain uses a higher-risk TLD ({tld})."
                )

                break

        # ----------------------------------------------------
        # NUMBERS
        # ----------------------------------------------------

        digit_count = sum(
            character.isdigit()
            for character in hostname
        )

        if digit_count >= 5:

            score += 10

            reasons.append(
                "Domain contains many numeric characters."
            )

        # ----------------------------------------------------
        # ENCODED CHARACTERS
        # ----------------------------------------------------

        if "%" in normalized_url:

            score += 8

            reasons.append(
                "URL contains encoded characters."
            )

        # ----------------------------------------------------
        # DOUBLE SLASH IN PATH
        # ----------------------------------------------------

        if "//" in parsed.path:

            score += 8

            reasons.append(
                "URL path contains unusual double slashes."
            )

        # ----------------------------------------------------
        # SPECIAL CHARACTERS
        # ----------------------------------------------------

        special_count = len(
            re.findall(
                r"[^a-zA-Z0-9:/._?=&%-]",
                normalized_url
            )
        )

        if special_count >= 3:

            score += 8

            reasons.append(
                "URL contains several unusual characters."
            )

        score = min(
            score,
            100
        )

        if not reasons:

            reasons.append(
                "No major suspicious URL patterns were detected."
            )

        return {
            "score": score,
            "hostname": hostname,
            "reasons": reasons
        }


# ============================================================
# MAIN APPLICATION
# ============================================================

class ShieldAI(QMainWindow):

    def __init__(self):

        super().__init__()

        self.setWindowTitle(
            "ShieldAI PC"
        )

        self.resize(
            1200,
            780
        )

        self.setMinimumSize(
            1000,
            680
        )

        # ----------------------------------------------------
        # LOAD PHISHING MODEL
        # ----------------------------------------------------

        self.phishing_detector = PhishingDetector()

        # ----------------------------------------------------
        # LOAD HEURISTIC ANALYZER
        # ----------------------------------------------------

        self.url_analyzer = URLAnalyzer()

        # ----------------------------------------------------
        # LOAD URL ML MODEL
        # ----------------------------------------------------

        print("Loading URL ML classifier...")

        self.url_model = joblib.load(
            URL_MODEL_PATH
        )

        print("URL ML classifier loaded successfully.")

        # ----------------------------------------------------
        # LOAD SECURITY ASSISTANT
        # ----------------------------------------------------

        self.security_assistant = SecurityAssistant()

        self.build_ui()

    # ========================================================
    # MAIN UI
    # ========================================================

    def build_ui(self):

        root = QWidget()

        self.setCentralWidget(
            root
        )

        main_layout = QHBoxLayout(
            root
        )

        main_layout.setContentsMargins(
            0,
            0,
            0,
            0
        )

        main_layout.setSpacing(
            0
        )

        # ====================================================
        # SIDEBAR
        # ====================================================

        sidebar = QFrame()

        sidebar.setObjectName(
            "sidebar"
        )

        sidebar.setFixedWidth(
            230
        )

        sidebar_layout = QVBoxLayout(
            sidebar
        )

        sidebar_layout.setContentsMargins(
            22,
            30,
            22,
            25
        )

        sidebar_layout.setSpacing(
            12
        )

        logo = QLabel(
            "ShieldAI PC"
        )

        logo.setObjectName(
            "sidebarTitle"
        )

        subtitle = QLabel(
            "Offline Security Assistant"
        )

        subtitle.setObjectName(
            "sidebarSubtitle"
        )

        sidebar_layout.addWidget(
            logo
        )

        sidebar_layout.addWidget(
            subtitle
        )

        sidebar_layout.addSpacing(
            25
        )

        # ----------------------------------------------------
        # MESSAGE NAVIGATION
        # ----------------------------------------------------

        self.message_nav = QPushButton(
            "Message Scanner"
        )

        self.message_nav.setObjectName(
            "navButtonActive"
        )

        self.message_nav.clicked.connect(
            lambda: self.switch_page(0)
        )

        sidebar_layout.addWidget(
            self.message_nav
        )

        # ----------------------------------------------------
        # URL NAVIGATION
        # ----------------------------------------------------

        self.url_nav = QPushButton(
            "URL Scanner"
        )

        self.url_nav.setObjectName(
            "navButton"
        )

        self.url_nav.clicked.connect(
            lambda: self.switch_page(1)
        )

        sidebar_layout.addWidget(
            self.url_nav
        )

        # ----------------------------------------------------
        # SECURITY ASSISTANT NAVIGATION
        # ----------------------------------------------------

        self.assistant_nav = QPushButton(
            "Security Assistant"
        )

        self.assistant_nav.setObjectName(
            "navButton"
        )

        self.assistant_nav.clicked.connect(
            lambda: self.switch_page(2)
        )

        sidebar_layout.addWidget(
            self.assistant_nav
        )

        sidebar_layout.addStretch()

        device_label = QLabel(
            "Local AI\nSnapdragon optimized"
        )

        device_label.setObjectName(
            "deviceInfo"
        )

        sidebar_layout.addWidget(
            device_label
        )

        main_layout.addWidget(
            sidebar
        )

        # ====================================================
        # CONTENT AREA
        # ====================================================

        content = QWidget()

        content_layout = QVBoxLayout(
            content
        )

        content_layout.setContentsMargins(
            45,
            35,
            45,
            30
        )

        self.pages = QStackedWidget()

        self.message_page = (
            self.build_message_page()
        )

        self.url_page = (
            self.build_url_page()
        )

        self.assistant_page = (
            self.build_assistant_page()
        )

        self.pages.addWidget(
            self.message_page
        )

        self.pages.addWidget(
            self.url_page
        )

        self.pages.addWidget(
            self.assistant_page
        )

        content_layout.addWidget(
            self.pages
        )

        main_layout.addWidget(
            content
        )

        self.apply_styles()

    # ========================================================
    # MESSAGE SCANNER PAGE
    # ========================================================

    def build_message_page(self):

        page = QWidget()

        layout = QVBoxLayout(
            page
        )

        layout.setSpacing(
            18
        )

        title = QLabel(
            "Message Scanner"
        )

        title.setObjectName(
            "pageTitle"
        )

        subtitle = QLabel(
            "Analyze emails and messages for phishing threats using the local AI model."
        )

        subtitle.setObjectName(
            "pageSubtitle"
        )

        layout.addWidget(
            title
        )

        layout.addWidget(
            subtitle
        )

        separator = QFrame()

        separator.setFrameShape(
            QFrame.HLine
        )

        layout.addWidget(
            separator
        )

        label = QLabel(
            "Message or Email Content"
        )

        label.setObjectName(
            "sectionTitle"
        )

        layout.addWidget(
            label
        )

        self.message_input = QTextEdit()

        self.configure_text_palette(
            self.message_input
        )

        self.message_input.setPlaceholderText(
            "Paste an email, SMS, or suspicious message here..."
        )

        self.message_input.setMinimumHeight(
            210
        )

        layout.addWidget(
            self.message_input
        )

        buttons = QHBoxLayout()

        analyze_button = QPushButton(
            "Analyze Message"
        )

        analyze_button.clicked.connect(
            self.analyze_message
        )

        clear_button = QPushButton(
            "Clear"
        )

        clear_button.setObjectName(
            "secondaryButton"
        )

        clear_button.clicked.connect(
            self.clear_message
        )

        sample_button = QPushButton(
            "Load Sample"
        )

        sample_button.setObjectName(
            "secondaryButton"
        )

        sample_button.clicked.connect(
            self.load_message_sample
        )

        buttons.addWidget(
            analyze_button
        )

        buttons.addWidget(
            clear_button
        )

        buttons.addWidget(
            sample_button
        )

        buttons.addStretch()

        layout.addLayout(
            buttons
        )

        self.message_result = QFrame()

        self.message_result.setObjectName(
            "resultBox"
        )

        result_layout = QVBoxLayout(
            self.message_result
        )

        self.message_result_title = QLabel(
            "Waiting for analysis"
        )

        self.message_result_title.setObjectName(
            "resultTitle"
        )

        self.message_risk = QLabel(
            "Enter a message to begin."
        )

        self.message_probability = QLabel(
            "Phishing probability: --"
        )

        self.message_progress = QProgressBar()

        self.message_progress.setRange(
            0,
            100
        )

        self.message_progress.setValue(
            0
        )

        self.message_safe = QLabel(
            "Safe probability: --"
        )

        self.message_advice = QLabel(
            ""
        )

        self.message_advice.setWordWrap(
            True
        )

        result_layout.addWidget(
            self.message_result_title
        )

        result_layout.addWidget(
            self.message_risk
        )

        result_layout.addWidget(
            self.message_probability
        )

        result_layout.addWidget(
            self.message_progress
        )

        result_layout.addWidget(
            self.message_safe
        )

        result_layout.addWidget(
            self.message_advice
        )

        layout.addWidget(
            self.message_result
        )

        layout.addStretch()

        return page

    # ========================================================
    # URL SCANNER PAGE
    # ========================================================

    def build_url_page(self):

        page = QWidget()

        layout = QVBoxLayout(
            page
        )

        layout.setSpacing(
            18
        )

        title = QLabel(
            "URL Scanner"
        )

        title.setObjectName(
            "pageTitle"
        )

        subtitle = QLabel(
            "Analyze website links using a local ML classifier and security heuristics."
        )

        subtitle.setObjectName(
            "pageSubtitle"
        )

        layout.addWidget(
            title
        )

        layout.addWidget(
            subtitle
        )

        separator = QFrame()

        separator.setFrameShape(
            QFrame.HLine
        )

        layout.addWidget(
            separator
        )

        label = QLabel(
            "Website URL"
        )

        label.setObjectName(
            "sectionTitle"
        )

        layout.addWidget(
            label
        )

        self.url_input = QLineEdit()

        self.url_input.setPlaceholderText(
            "Example: https://example.com"
        )

        layout.addWidget(
            self.url_input
        )

        buttons = QHBoxLayout()

        scan_button = QPushButton(
            "Scan URL"
        )

        scan_button.clicked.connect(
            self.scan_url
        )

        clear_button = QPushButton(
            "Clear"
        )

        clear_button.setObjectName(
            "secondaryButton"
        )

        clear_button.clicked.connect(
            self.clear_url
        )

        sample_button = QPushButton(
            "Load Sample"
        )

        sample_button.setObjectName(
            "secondaryButton"
        )

        sample_button.clicked.connect(
            self.load_url_sample
        )

        buttons.addWidget(
            scan_button
        )

        buttons.addWidget(
            clear_button
        )

        buttons.addWidget(
            sample_button
        )

        buttons.addStretch()

        layout.addLayout(
            buttons
        )

        self.url_result = QFrame()

        self.url_result.setObjectName(
            "resultBox"
        )

        result_layout = QVBoxLayout(
            self.url_result
        )

        self.url_result_title = QLabel(
            "Waiting for analysis"
        )

        self.url_result_title.setObjectName(
            "resultTitle"
        )

        self.url_risk = QLabel(
            "Enter a URL to begin."
        )

        self.url_score = QLabel(
            "Hybrid risk score: --"
        )

        self.url_progress = QProgressBar()

        self.url_progress.setRange(
            0,
            100
        )

        self.url_progress.setValue(
            0
        )

        self.url_domain = QLabel(
            "Domain: --"
        )

        self.url_ml_probability = QLabel(
            "ML malicious probability: --"
        )

        self.url_heuristic_score = QLabel(
            "Heuristic risk score: --"
        )

        self.url_reasons = QLabel(
            ""
        )

        self.url_reasons.setWordWrap(
            True
        )

        result_layout.addWidget(
            self.url_result_title
        )

        result_layout.addWidget(
            self.url_risk
        )

        result_layout.addWidget(
            self.url_score
        )

        result_layout.addWidget(
            self.url_progress
        )

        result_layout.addWidget(
            self.url_domain
        )

        result_layout.addWidget(
            self.url_ml_probability
        )

        result_layout.addWidget(
            self.url_heuristic_score
        )

        result_layout.addWidget(
            self.url_reasons
        )

        layout.addWidget(
            self.url_result
        )

        layout.addStretch()

        note = QLabel(
            "URL Scanner combines a local ML classifier with offline security heuristics."
        )

        note.setObjectName(
            "note"
        )

        layout.addWidget(
            note
        )

        return page

    # ========================================================
    # SECURITY ASSISTANT PAGE
    # ========================================================

    def build_assistant_page(self):

        page = QWidget()

        layout = QVBoxLayout(
            page
        )

        layout.setSpacing(
            18
        )

        title = QLabel(
            "Security Assistant"
        )

        title.setObjectName(
            "pageTitle"
        )

        subtitle = QLabel(
            "Get offline cybersecurity guidance for common scams and security threats."
        )

        subtitle.setObjectName(
            "pageSubtitle"
        )

        layout.addWidget(
            title
        )

        layout.addWidget(
            subtitle
        )

        separator = QFrame()

        separator.setFrameShape(
            QFrame.HLine
        )

        layout.addWidget(
            separator
        )

        question_label = QLabel(
            "Ask a Security Question"
        )

        question_label.setObjectName(
            "sectionTitle"
        )

        layout.addWidget(
            question_label
        )

        self.assistant_input = QTextEdit()

        self.configure_text_palette(
            self.assistant_input
        )

        self.assistant_input.setPlaceholderText(
            "Example: What should I do if I receive a phishing email?"
        )

        self.assistant_input.setMaximumHeight(
            130
        )

        layout.addWidget(
            self.assistant_input
        )

        buttons = QHBoxLayout()

        ask_button = QPushButton(
            "Ask ShieldAI"
        )

        ask_button.clicked.connect(
            self.ask_security_assistant
        )

        clear_button = QPushButton(
            "Clear"
        )

        clear_button.setObjectName(
            "secondaryButton"
        )

        clear_button.clicked.connect(
            self.clear_assistant
        )

        sample_button = QPushButton(
            "Load Sample"
        )

        sample_button.setObjectName(
            "secondaryButton"
        )

        sample_button.clicked.connect(
            self.load_assistant_sample
        )

        buttons.addWidget(
            ask_button
        )

        buttons.addWidget(
            clear_button
        )

        buttons.addWidget(
            sample_button
        )

        buttons.addStretch()

        layout.addLayout(
            buttons
        )

        response_box = QFrame()

        response_box.setObjectName(
            "resultBox"
        )

        response_layout = QVBoxLayout(
            response_box
        )

        response_title = QLabel(
            "ShieldAI Response"
        )

        response_title.setObjectName(
            "resultTitle"
        )

        self.assistant_response = QLabel(
            "Ask a cybersecurity question to get offline guidance."
        )

        self.assistant_response.setWordWrap(
            True
        )

        self.assistant_response.setTextInteractionFlags(
            Qt.TextSelectableByMouse
        )

        response_layout.addWidget(
            response_title
        )

        response_layout.addWidget(
            self.assistant_response
        )

        layout.addWidget(
            response_box
        )

        layout.addStretch()

        note = QLabel(
            "Security Assistant currently uses an offline local security guidance engine."
        )

        note.setObjectName(
            "note"
        )

        layout.addWidget(
            note
        )

        return page

    # ========================================================
    # NAVIGATION
    # ========================================================

    def switch_page(self, index):

        self.pages.setCurrentIndex(
            index
        )

        buttons = [
            self.message_nav,
            self.url_nav,
            self.assistant_nav
        ]

        for i, button in enumerate(
            buttons
        ):

            if i == index:

                button.setObjectName(
                    "navButtonActive"
                )

            else:

                button.setObjectName(
                    "navButton"
                )

            button.style().unpolish(
                button
            )

            button.style().polish(
                button
            )

    # ========================================================
    # MESSAGE ACTIONS
    # ========================================================

    def analyze_message(self):

        text = (
            self.message_input
            .toPlainText()
            .strip()
        )

        if not text:

            self.message_result_title.setText(
                "No message entered"
            )

            return

        try:

            result = self.phishing_detector.predict(
                text
            )

            phishing = (
                result["phishing_probability"] * 100
            )

            safe = (
                result["safe_probability"] * 100
            )

            status = result["status"]

            self.message_result_title.setText(
                status
            )

            self.message_risk.setText(
                f"Risk Level: {result['risk']}"
            )

            self.message_probability.setText(
                f"Phishing probability: {phishing:.2f}%"
            )

            self.message_safe.setText(
                f"Safe probability: {safe:.2f}%"
            )

            self.message_progress.setValue(
                int(phishing)
            )

            if status == "PHISHING":

                self.message_result_title.setStyleSheet(
                    "color: #B42318;"
                )

                advice = (
                    "Do not click links, open attachments, provide OTPs, "
                    "passwords, banking information, or other sensitive data. "
                    "Verify the sender independently."
                )

            elif status == "SUSPICIOUS":

                self.message_result_title.setStyleSheet(
                    "color: #B54708;"
                )

                advice = (
                    "Verify the sender and any included links "
                    "before taking action."
                )

            else:

                self.message_result_title.setStyleSheet(
                    "color: #067647;"
                )

                advice = (
                    "No strong phishing indicators were detected. "
                    "Continue normal security precautions."
                )

            self.message_advice.setText(
                "Security recommendation: "
                + advice
            )

        except Exception as error:

            self.message_result_title.setText(
                "Analysis Error"
            )

            self.message_advice.setText(
                str(error)
            )

    def clear_message(self):

        self.message_input.clear()

        self.message_result_title.setText(
            "Waiting for analysis"
        )

        self.message_result_title.setStyleSheet(
            "color: #172033;"
        )

        self.message_risk.setText(
            "Enter a message to begin."
        )

        self.message_probability.setText(
            "Phishing probability: --"
        )

        self.message_safe.setText(
            "Safe probability: --"
        )

        self.message_progress.setValue(
            0
        )

        self.message_advice.clear()

    def load_message_sample(self):

        self.message_input.setPlainText(
            "Your UPI account has been blocked. "
            "Verify your identity immediately using this link "
            "or your account will be permanently suspended."
        )

    # ========================================================
    # HYBRID URL ACTIONS
    # ========================================================

    def scan_url(self):

        url = (
            self.url_input
            .text()
            .strip()
        )

        if not url:

            self.url_result_title.setText(
                "No URL entered"
            )

            return

        try:

            # ------------------------------------------------
            # HEURISTIC ANALYSIS
            # ------------------------------------------------

            heuristic_result = (
                self.url_analyzer.analyze(
                    url
                )
            )

            heuristic_score = float(
                heuristic_result["score"]
            )

            # ------------------------------------------------
            # ML ANALYSIS
            # ------------------------------------------------

            ml_probability = (
                self.url_model.predict_proba(
                    [url]
                )[0][1]
            )

            ml_score = float(
                ml_probability * 100
            )

            # ------------------------------------------------
            # HYBRID SCORE
            #
            # 70% ML
            # 30% HEURISTIC
            # ------------------------------------------------

            final_score = (
                (ml_score * 0.70)
                +
                (heuristic_score * 0.30)
            )

            final_score = max(
                0,
                min(
                    final_score,
                    100
                )
            )

            # ------------------------------------------------
            # FINAL CLASSIFICATION
            # ------------------------------------------------

            if final_score >= 60:

                status = "DANGEROUS"
                risk = "High Risk"

            elif final_score >= 35:

                status = "SUSPICIOUS"
                risk = "Medium Risk"

            else:

                status = "LOW RISK"
                risk = "Low Risk"

            # ------------------------------------------------
            # UPDATE UI
            # ------------------------------------------------

            self.url_result_title.setText(
                status
            )

            self.url_risk.setText(
                f"Risk Level: {risk}"
            )

            self.url_score.setText(
                f"Hybrid risk score: {final_score:.2f}/100"
            )

            self.url_progress.setValue(
                int(final_score)
            )

            self.url_domain.setText(
                "Domain: "
                + heuristic_result["hostname"]
            )

            self.url_ml_probability.setText(
                f"ML malicious probability: {ml_score:.2f}%"
            )

            self.url_heuristic_score.setText(
                f"Heuristic risk score: {heuristic_score:.0f}/100"
            )

            # ------------------------------------------------
            # FINDINGS
            # ------------------------------------------------

            findings = []

            for reason in heuristic_result["reasons"]:

                findings.append(
                    f"• {reason}"
                )

            self.url_reasons.setText(
                "Security findings:\n"
                + "\n".join(findings)
            )

            # ------------------------------------------------
            # COLOR
            # ------------------------------------------------

            if status == "DANGEROUS":

                self.url_result_title.setStyleSheet(
                    "color: #B42318;"
                )

            elif status == "SUSPICIOUS":

                self.url_result_title.setStyleSheet(
                    "color: #B54708;"
                )

            else:

                self.url_result_title.setStyleSheet(
                    "color: #067647;"
                )

        except Exception as error:

            self.url_result_title.setText(
                "Analysis Error"
            )

            self.url_result_title.setStyleSheet(
                "color: #B42318;"
            )

            self.url_reasons.setText(
                str(error)
            )

    def clear_url(self):

        self.url_input.clear()

        self.url_result_title.setText(
            "Waiting for analysis"
        )

        self.url_result_title.setStyleSheet(
            "color: #172033;"
        )

        self.url_risk.setText(
            "Enter a URL to begin."
        )

        self.url_score.setText(
            "Hybrid risk score: --"
        )

        self.url_progress.setValue(
            0
        )

        self.url_domain.setText(
            "Domain: --"
        )

        self.url_ml_probability.setText(
            "ML malicious probability: --"
        )

        self.url_heuristic_score.setText(
            "Heuristic risk score: --"
        )

        self.url_reasons.clear()

    def load_url_sample(self):

        self.url_input.setText(
            "http://secure-bank-login."
            "verify-account-support.xyz/"
            "update/login"
        )

    # ========================================================
    # SECURITY ASSISTANT
    # ========================================================

    def ask_security_assistant(self):

        question = (
            self.assistant_input
            .toPlainText()
            .strip()
        )

        if not question:

            self.assistant_response.setText(
                "Please enter a cybersecurity question."
            )

            return

        try:

            response = (
                self.security_assistant.respond(
                    question
                )
            )

            self.assistant_response.setText(
                response
            )

        except Exception as error:

            self.assistant_response.setText(
                "Unable to generate security guidance.\n\n"
                + str(error)
            )

    def clear_assistant(self):

        self.assistant_input.clear()

        self.assistant_response.setText(
            "Ask a cybersecurity question "
            "to get offline guidance."
        )

    def load_assistant_sample(self):

        self.assistant_input.setPlainText(
            "What should I do if I receive "
            "a phishing email?"
        )

    # ========================================================
    # TEXT PALETTE
    # ========================================================

    def configure_text_palette(
        self,
        widget
    ):

        palette = widget.palette()

        palette.setColor(
            QPalette.ColorRole.Text,
            QColor("#111827")
        )

        palette.setColor(
            QPalette.ColorRole.Base,
            QColor("#FFFFFF")
        )

        palette.setColor(
            QPalette.ColorRole.PlaceholderText,
            QColor("#7A8491")
        )

        widget.setPalette(
            palette
        )

    # ========================================================
    # STYLES
    # ========================================================

    def apply_styles(self):

        self.setStyleSheet(
            """
            QMainWindow {
                background-color: #FFFFFF;
            }

            QWidget {
                font-family: Arial;
                color: #172033;
            }

            #sidebar {
                background-color: #F5F7FA;
                border-right: 1px solid #D9E0E8;
            }

            #sidebarTitle {
                font-size: 24px;
                font-weight: 700;
                color: #123B72;
            }

            #sidebarSubtitle {
                font-size: 12px;
                color: #667085;
            }

            #deviceInfo {
                font-size: 12px;
                color: #667085;
            }

            #navButton,
            #navButtonActive {
                text-align: left;
                padding: 12px 14px;
                border-radius: 5px;
                font-size: 14px;
                font-weight: 600;
            }

            #navButton {
                background-color: transparent;
                color: #344054;
                border: none;
            }

            #navButton:hover {
                background-color: #E8EEF6;
            }

            #navButtonActive {
                background-color: #1F66C2;
                color: #FFFFFF;
                border: none;
            }

            #pageTitle {
                font-size: 30px;
                font-weight: 700;
                color: #123B72;
            }

            #pageSubtitle {
                font-size: 14px;
                color: #667085;
            }

            #sectionTitle {
                font-size: 16px;
                font-weight: 600;
            }

            QTextEdit,
            QLineEdit {
                border: 1px solid #C7D0DC;
                border-radius: 6px;
                padding: 12px;
                background-color: #FFFFFF;
                color: #111827;
                font-size: 14px;
            }

            QTextEdit:focus,
            QLineEdit:focus {
                border: 2px solid #246BCE;
            }

            QPushButton {
                background-color: #1F66C2;
                color: #FFFFFF;
                border: none;
                border-radius: 5px;
                padding: 11px 22px;
                font-size: 14px;
                font-weight: 600;
            }

            QPushButton:hover {
                background-color: #1957A7;
            }

            #secondaryButton {
                background-color: #EEF2F7;
                color: #24344D;
                border: 1px solid #D9E0E8;
            }

            #secondaryButton:hover {
                background-color: #DEE5EE;
            }

            #resultBox {
                border: 1px solid #D7DEE8;
                border-radius: 6px;
                background-color: #F8FAFC;
                padding: 15px;
            }

            #resultTitle {
                font-size: 22px;
                font-weight: 700;
            }

            QProgressBar {
                height: 19px;
                border: 1px solid #C5CDD8;
                border-radius: 4px;
                text-align: center;
                background-color: #FFFFFF;
                color: #111827;
            }

            QProgressBar::chunk {
                background-color: #246BCE;
            }

            #note {
                color: #667085;
                font-size: 12px;
            }
            """
        )


# ============================================================
# RUN APPLICATION
# ============================================================

if __name__ == "__main__":

    app = QApplication(
        sys.argv
    )

    window = ShieldAI()

    window.show()

    sys.exit(
        app.exec()
    )