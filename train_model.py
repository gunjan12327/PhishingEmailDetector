import pandas as pd
import pickle

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report
)


# ==========================================
# 1. Load Dataset
# ==========================================

file_path = "dataset/phishing_email.csv"

df = pd.read_csv(file_path)

print("Dataset loaded successfully!")
print("Total emails:", len(df))


# ==========================================
# 2. Select Required Columns
# ==========================================

df = df[["text_combined", "label"]]

# Remove empty values
df = df.dropna()

# Convert email text to string
df["text_combined"] = df["text_combined"].astype(str)


# ==========================================
# 3. Prepare Features and Labels
# ==========================================

X = df["text_combined"]
y = df["label"]


# ==========================================
# 4. Train-Test Split
# ==========================================

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("Training emails:", len(X_train))
print("Testing emails:", len(X_test))


# ==========================================
# 5. TF-IDF Vectorization
# ==========================================

vectorizer = TfidfVectorizer(
    max_features=10000,
    stop_words="english"
)

X_train_tfidf = vectorizer.fit_transform(X_train)
X_test_tfidf = vectorizer.transform(X_test)


print("TF-IDF conversion completed!")


# ==========================================
# 6. Train Machine Learning Model
# ==========================================

model = LogisticRegression(
    max_iter=1000
)

model.fit(X_train_tfidf, y_train)

print("Machine Learning model trained!")


# ==========================================
# 7. Make Predictions
# ==========================================

y_pred = model.predict(X_test_tfidf)


# ==========================================
# 8. Calculate Performance
# ==========================================

accuracy = accuracy_score(y_test, y_pred)

precision = precision_score(
    y_test,
    y_pred,
    average="weighted",
    zero_division=0
)

recall = recall_score(
    y_test,
    y_pred,
    average="weighted",
    zero_division=0
)

f1 = f1_score(
    y_test,
    y_pred,
    average="weighted",
    zero_division=0
)


# ==========================================
# 9. Display Results
# ==========================================

print("\n==============================")
print("MODEL PERFORMANCE")
print("==============================")

print(f"Accuracy  : {accuracy * 100:.2f}%")
print(f"Precision : {precision * 100:.2f}%")
print(f"Recall    : {recall * 100:.2f}%")
print(f"F1 Score  : {f1 * 100:.2f}%")


print("\nClassification Report:")
print(classification_report(
    y_test,
    y_pred,
    zero_division=0
))


# ==========================================
# 10. Save Model
# ==========================================

with open("model.pkl", "wb") as file:
    pickle.dump(model, file)


# ==========================================
# 11. Save Vectorizer
# ==========================================

with open("vectorizer.pkl", "wb") as file:
    pickle.dump(vectorizer, file)


print("\n==============================")
print("MODEL SAVED SUCCESSFULLY!")
print("==============================")

print("model.pkl created")
print("vectorizer.pkl created")