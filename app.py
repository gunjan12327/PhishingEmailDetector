from flask import Flask, render_template, request
import pickle
import re

app = Flask(__name__)

# Load Machine Learning model
with open("model.pkl", "rb") as file:
    model = pickle.load(file)

# Load TF-IDF vectorizer
with open("vectorizer.pkl", "rb") as file:
    vectorizer = pickle.load(file)


# Detect URLs
def detect_urls(email):
    return re.findall(
        r'https?://[^\s]+|www\.[^\s]+',
        email
    )


# Detect suspicious indicators
def detect_indicators(email, urls):
    text = email.lower()
    indicators = []

    urgent_words = [
        "urgent",
        "immediately",
        "act now",
        "account suspended",
        "account blocked",
        "verify now"
    ]

    credential_words = [
        "password",
        "otp",
        "username",
        "login",
        "verify your account"
    ]

    money_words = [
        "winner",
        "lottery",
        "prize",
        "reward",
        "bank details",
        "money"
    ]

    # Check urgent language
    if any(word in text for word in urgent_words):
        indicators.append("Urgent or threatening language detected")

    # Check credential requests
    if any(word in text for word in credential_words):
        indicators.append("Credential or account information requested")

    # Check money/prize words
    if any(word in text for word in money_words):
        indicators.append("Money, prize or reward related wording detected")

    # Check URLs
    if urls:
        indicators.append("URL/link detected in email")

    return indicators


@app.route("/", methods=["GET", "POST"])
def home():

    result = None
    confidence = None
    urls = []
    indicators = []
    risk_level = None

    if request.method == "POST":

        email = request.form.get("email", "")

        # Detect URLs
        urls = detect_urls(email)

        # Detect suspicious indicators
        indicators = detect_indicators(email, urls)

        # Convert email into TF-IDF features
        email_vector = vectorizer.transform([email])

        # ML prediction
        prediction = model.predict(email_vector)[0]

        # Confidence
        probabilities = model.predict_proba(email_vector)[0]
        confidence = round(max(probabilities) * 100, 2)

        # Result
        if prediction == "phishing":
            result = "⚠️ PHISHING EMAIL"
        else:
            result = "✅ LEGITIMATE EMAIL"

        # Risk level
        if prediction == "phishing" and confidence >= 80:
            risk_level = "HIGH"

        elif prediction == "phishing":
            risk_level = "MEDIUM"

        elif indicators:
            risk_level = "MEDIUM"

        else:
            risk_level = "LOW"

    return render_template(
        "index.html",
        result=result,
        confidence=confidence,
        urls=urls,
        indicators=indicators,
        risk_level=risk_level
    )


if __name__ == "__main__":
    app.run(debug=True)