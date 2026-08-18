from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash
)

import pickle
import re
import sqlite3
import json

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)


# ==================================================
# FLASK APPLICATION
# ==================================================

app = Flask(__name__)

# IMPORTANT:
# Change this to your own random secret key later.
app.secret_key = "phishguard-ai-secret-key-2026"


# ==================================================
# DATABASE CONFIGURATION
# ==================================================

DATABASE = "phishing_guard.db"


def get_db():

    connection = sqlite3.connect(DATABASE)

    connection.row_factory = sqlite3.Row

    return connection


# ==================================================
# CREATE DATABASE TABLES
# ==================================================

def init_database():

    connection = get_db()

    cursor = connection.cursor()

    # ----------------------------------------------
    # USERS TABLE
    # ----------------------------------------------

    cursor.execute("""
                   CREATE TABLE IF NOT EXISTS users (

                                                        id INTEGER PRIMARY KEY AUTOINCREMENT,

                                                        name TEXT NOT NULL,

                                                        email TEXT UNIQUE NOT NULL,

                                                        password TEXT NOT NULL,

                                                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP

                   )
                   """)

    # ----------------------------------------------
    # ANALYSIS HISTORY TABLE
    # ----------------------------------------------

    cursor.execute("""
                   CREATE TABLE IF NOT EXISTS analyses (

                                                           id INTEGER PRIMARY KEY AUTOINCREMENT,

                                                           user_id INTEGER NOT NULL,

                                                           email_text TEXT NOT NULL,

                                                           prediction TEXT NOT NULL,

                                                           confidence REAL NOT NULL,

                                                           risk_score INTEGER NOT NULL,

                                                           risk_level TEXT NOT NULL,

                                                           indicators TEXT,

                                                           urls TEXT,

                                                           created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

                                                           FOREIGN KEY (user_id)
                       REFERENCES users(id)

                       )
                   """)

    connection.commit()

    connection.close()


# Create database when application starts
init_database()


# ==================================================
# LOAD MACHINE LEARNING MODEL
# ==================================================

with open("model.pkl", "rb") as file:

    model = pickle.load(file)


# ==================================================
# LOAD TF-IDF VECTORIZER
# ==================================================

with open("vectorizer.pkl", "rb") as file:

    vectorizer = pickle.load(file)


# ==================================================
# DETECT URLs
# ==================================================

def detect_urls(email):

    pattern = r'https?://[^\s]+|www\.[^\s]+'

    return re.findall(pattern, email)


# ==================================================
# DETECT SUSPICIOUS EMAIL INDICATORS
# ==================================================

def detect_indicators(email, urls):

    text = email.lower()

    indicators = []

    urgent_words = [

        "urgent",
        "immediately",
        "act now",
        "account suspended",
        "account blocked",
        "verify now",
        "within 24 hours",
        "limited time"

    ]

    credential_words = [

        "password",
        "otp",
        "username",
        "login",
        "verify your account",
        "credit card",
        "bank details"

    ]

    money_words = [

        "winner",
        "lottery",
        "prize",
        "reward",
        "money",
        "cash",
        "payment",
        "refund"

    ]

    # ----------------------------------------------
    # Urgent language
    # ----------------------------------------------

    if any(
            word in text
            for word in urgent_words
    ):

        indicators.append(
            "Urgent or threatening language detected"
        )


    # ----------------------------------------------
    # Credential request
    # ----------------------------------------------

    if any(
            word in text
            for word in credential_words
    ):

        indicators.append(
            "Credential or account information requested"
        )


    # ----------------------------------------------
    # Money related words
    # ----------------------------------------------

    if any(
            word in text
            for word in money_words
    ):

        indicators.append(
            "Money, prize or payment related wording detected"
        )


    # ----------------------------------------------
    # URL detected
    # ----------------------------------------------

    if urls:

        indicators.append(
            "URL/link detected in email"
        )


    return indicators


# ==================================================
# ANALYZE URLs
# ==================================================

def analyze_urls(urls):

    url_analysis = []

    suspicious_words = [

        "login",
        "verify",
        "password",
        "account",
        "secure",
        "update",
        "bank",
        "payment",
        "confirm"

    ]

    for url in urls:

        reasons = []


        # ------------------------------------------
        # HTTP instead of HTTPS
        # ------------------------------------------

        if url.lower().startswith("http://"):

            reasons.append(
                "HTTP connection - HTTPS not used"
            )


        # ------------------------------------------
        # IP address instead of domain
        # ------------------------------------------

        if re.search(
                r'https?://\d{1,3}(\.\d{1,3}){3}',
                url
        ):

            reasons.append(
                "IP address used instead of a domain name"
            )


        # ------------------------------------------
        # @ symbol
        # ------------------------------------------

        if "@" in url:

            reasons.append(
                "@ symbol detected in URL"
            )


        # ------------------------------------------
        # Very long URL
        # ------------------------------------------

        if len(url) > 100:

            reasons.append(
                "Unusually long URL"
            )


        # ------------------------------------------
        # Suspicious keywords
        # ------------------------------------------

        lower_url = url.lower()

        found_words = []

        for word in suspicious_words:

            if word in lower_url:

                found_words.append(word)


        if found_words:

            reasons.append(
                "Suspicious keyword(s): "
                + ", ".join(found_words)
            )


        # ------------------------------------------
        # URL risk
        # ------------------------------------------

        if len(reasons) >= 2:

            risk = "HIGH"

        elif len(reasons) == 1:

            risk = "MEDIUM"

        else:

            risk = "LOW"


        url_analysis.append({

            "url": url,

            "reasons": reasons,

            "risk": risk

        })


    return url_analysis


# ==================================================
# CALCULATE OVERALL RISK SCORE
# ==================================================

def calculate_risk_score(
        prediction,
        confidence,
        indicators,
        url_analysis
):

    score = 0


    # ----------------------------------------------
    # ML prediction
    # ----------------------------------------------

    if prediction == "phishing":

        score += 50

        if confidence >= 90:

            score += 20

        elif confidence >= 80:

            score += 15

        else:

            score += 10

    else:

        if confidence < 80:

            score += 15


    # ----------------------------------------------
    # Suspicious indicators
    # ----------------------------------------------

    score += min(
        len(indicators) * 10,
        30
    )


    # ----------------------------------------------
    # URL analysis
    # ----------------------------------------------

    for item in url_analysis:

        if item["risk"] == "HIGH":

            score += 20

        elif item["risk"] == "MEDIUM":

            score += 10


    # ----------------------------------------------
    # Maximum score
    # ----------------------------------------------

    score = min(score, 100)


    # ----------------------------------------------
    # Risk level
    # ----------------------------------------------

    if score >= 70:

        risk_level = "HIGH"

    elif score >= 40:

        risk_level = "MEDIUM"

    else:

        risk_level = "LOW"


    return score, risk_level


# ==================================================
# LOGIN REQUIRED CHECK
# ==================================================

def login_required():

    return "user_id" in session


# ==================================================
# LANDING PAGE
# ==================================================

@app.route("/")
def index():

    if "user_id" in session:

        return redirect(
            url_for("dashboard")
        )

    return redirect(
        url_for("login")
    )


# ==================================================
# SIGNUP
# ==================================================

@app.route(
    "/signup",
    methods=["GET", "POST"]
)
def signup():

    if "user_id" in session:

        return redirect(
            url_for("dashboard")
        )


    if request.method == "POST":

        name = request.form.get(
            "name",
            ""
        ).strip()

        email = request.form.get(
            "email",
            ""
        ).strip().lower()

        password = request.form.get(
            "password",
            ""
        )

        confirm_password = request.form.get(
            "confirm_password",
            ""
        )


        # ------------------------------------------
        # Validation
        # ------------------------------------------

        if not name or not email or not password:

            flash(
                "Please fill all required fields.",
                "error"
            )

            return render_template(
                "signup.html"
            )


        if password != confirm_password:

            flash(
                "Passwords do not match.",
                "error"
            )

            return render_template(
                "signup.html"
            )


        if len(password) < 6:

            flash(
                "Password must contain at least 6 characters.",
                "error"
            )

            return render_template(
                "signup.html"
            )


        # ------------------------------------------
        # Save user
        # ------------------------------------------

        connection = get_db()

        cursor = connection.cursor()


        try:

            hashed_password = generate_password_hash(
                password
            )


            cursor.execute(
                """
                INSERT INTO users
                    (name, email, password)
                VALUES (?, ?, ?)
                """,
                (
                    name,
                    email,
                    hashed_password
                )
            )


            connection.commit()

            connection.close()


            flash(
                "Account created successfully. Please login.",
                "success"
            )


            return redirect(
                url_for("login")
            )


        except sqlite3.IntegrityError:

            connection.close()

            flash(
                "An account with this email already exists.",
                "error"
            )


    return render_template(
        "signup.html"
    )


# ==================================================
# LOGIN
# ==================================================

@app.route(
    "/login",
    methods=["GET", "POST"]
)
def login():

    if "user_id" in session:

        return redirect(
            url_for("dashboard")
        )


    if request.method == "POST":

        email = request.form.get(
            "email",
            ""
        ).strip().lower()

        password = request.form.get(
            "password",
            ""
        )


        connection = get_db()

        user = connection.execute(
            """
            SELECT *
            FROM users
            WHERE email = ?
            """,
            (email,)
        ).fetchone()


        connection.close()


        if user and check_password_hash(
                user["password"],
                password
        ):

            session["user_id"] = user["id"]

            session["user_name"] = user["name"]

            session["user_email"] = user["email"]


            return redirect(
                url_for("dashboard")
            )


        flash(
            "Invalid email or password.",
            "error"
        )


    return render_template(
        "login.html"
    )


# ==================================================
# LOGOUT
# ==================================================

@app.route("/logout")
def logout():

    session.clear()

    flash(
        "You have been logged out successfully.",
        "success"
    )

    return redirect(
        url_for("login")
    )


# ==================================================
# DASHBOARD
# ==================================================

@app.route("/dashboard")
def dashboard():

    if not login_required():

        return redirect(
            url_for("login")
        )


    user_id = session["user_id"]

    connection = get_db()


    # ----------------------------------------------
    # Total analyses
    # ----------------------------------------------

    total = connection.execute(
        """
        SELECT COUNT(*)
        FROM analyses
        WHERE user_id = ?
        """,
        (user_id,)
    ).fetchone()[0]


    # ----------------------------------------------
    # Phishing count
    # ----------------------------------------------

    phishing = connection.execute(
        """
        SELECT COUNT(*)
        FROM analyses
        WHERE user_id = ?
          AND prediction = 'PHISHING'
        """,
        (user_id,)
    ).fetchone()[0]


    # ----------------------------------------------
    # Legitimate count
    # ----------------------------------------------

    legitimate = connection.execute(
        """
        SELECT COUNT(*)
        FROM analyses
        WHERE user_id = ?
          AND prediction = 'LEGITIMATE'
        """,
        (user_id,)
    ).fetchone()[0]


    # ----------------------------------------------
    # High risk count
    # ----------------------------------------------

    high_risk = connection.execute(
        """
        SELECT COUNT(*)
        FROM analyses
        WHERE user_id = ?
          AND risk_level = 'HIGH'
        """,
        (user_id,)
    ).fetchone()[0]


    # ----------------------------------------------
    # Recent analyses
    # ----------------------------------------------

    recent = connection.execute(
        """
        SELECT *
        FROM analyses
        WHERE user_id = ?
        ORDER BY id DESC
            LIMIT 5
        """,
        (user_id,)
    ).fetchall()


    connection.close()


    return render_template(
        "dashboard.html",

        total=total,

        phishing=phishing,

        legitimate=legitimate,

        high_risk=high_risk,

        recent=recent

    )


# ==================================================
# EMAIL ANALYZER
# ==================================================

@app.route(
    "/analyze",
    methods=["GET", "POST"]
)
def analyze():

    if not login_required():

        return redirect(
            url_for("login")
        )


    result = None

    confidence = None

    email = ""

    urls = []

    indicators = []

    url_analysis = []

    risk_level = None

    risk_score = 0

    email_length = 0


    if request.method == "POST":

        email = request.form.get(
            "email",
            ""
        ).strip()


        # ------------------------------------------
        # Empty email validation
        # ------------------------------------------

        if not email:

            flash(
                "Please enter an email before analysis.",
                "error"
            )

            return render_template(
                "index.html",

                result=None,

                confidence=None,

                email="",

                urls=[],

                indicators=[],

                url_analysis=[],

                risk_level=None,

                risk_score=0,

                email_length=0

            )


        email_length = len(email)


        # ------------------------------------------
        # URL detection
        # ------------------------------------------

        urls = detect_urls(email)


        # ------------------------------------------
        # Suspicious indicators
        # ------------------------------------------

        indicators = detect_indicators(
            email,
            urls
        )


        # ------------------------------------------
        # URL analysis
        # ------------------------------------------

        url_analysis = analyze_urls(
            urls
        )


        # ------------------------------------------
        # ML prediction
        # ------------------------------------------

        email_vector = vectorizer.transform(
            [email]
        )


        prediction = model.predict(
            email_vector
        )[0]


        # ------------------------------------------
        # Confidence
        # ------------------------------------------

        probabilities = model.predict_proba(
            email_vector
        )[0]


        confidence = round(
            max(probabilities) * 100,
            2
        )


        # ------------------------------------------
        # Detection result
        # ------------------------------------------

        if prediction == "phishing":

            result = "PHISHING"

        else:

            result = "LEGITIMATE"


        # ------------------------------------------
        # Overall risk
        # ------------------------------------------

        risk_score, risk_level = calculate_risk_score(

            prediction,

            confidence,

            indicators,

            url_analysis

        )


        # ------------------------------------------
        # SAVE ANALYSIS
        # ------------------------------------------

        connection = get_db()


        connection.execute(
            """
            INSERT INTO analyses (

                user_id,
                email_text,
                prediction,
                confidence,
                risk_score,
                risk_level,
                indicators,
                urls

            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?)

            """,

            (

                session["user_id"],

                email,

                result,

                confidence,

                risk_score,

                risk_level,

                json.dumps(indicators),

                json.dumps(url_analysis)

            )

        )


        connection.commit()

        connection.close()


    return render_template(

        "index.html",

        result=result,

        confidence=confidence,

        email=email,

        urls=urls,

        indicators=indicators,

        url_analysis=url_analysis,

        risk_level=risk_level,

        risk_score=risk_score,

        email_length=email_length

    )


# ==================================================
# HISTORY
# ==================================================

@app.route("/history")
def history():

    if not login_required():

        return redirect(
            url_for("login")
        )


    connection = get_db()


    analyses = connection.execute(
        """
        SELECT *
        FROM analyses
        WHERE user_id = ?
        ORDER BY id DESC
        """,
        (session["user_id"],)
    ).fetchall()


    connection.close()


    return render_template(
        "history.html",
        analyses=analyses
    )


# ==================================================
# ANALYSIS DETAILS
# ==================================================

@app.route(
    "/analysis/<int:analysis_id>"
)
def analysis_details(analysis_id):

    if not login_required():

        return redirect(
            url_for("login")
        )


    connection = get_db()


    analysis = connection.execute(
        """
        SELECT *
        FROM analyses
        WHERE id = ?
          AND user_id = ?
        """,
        (
            analysis_id,
            session["user_id"]
        )
    ).fetchone()


    connection.close()


    if analysis is None:

        flash(
            "Analysis not found.",
            "error"
        )

        return redirect(
            url_for("history")
        )


    indicators = json.loads(
        analysis["indicators"]
        or "[]"
    )


    urls = json.loads(
        analysis["urls"]
        or "[]"
    )


    return render_template(

        "details.html",

        analysis=analysis,

        indicators=indicators,

        url_analysis=urls

    )


# ==================================================
# RUN APPLICATION
# ==================================================

if __name__ == "__main__":

    app.run(
        debug=True
    )