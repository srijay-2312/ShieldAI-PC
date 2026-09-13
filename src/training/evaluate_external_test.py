from datasets import load_dataset
import joblib
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

MODEL_PATH = "models/phishing_baseline.pkl"

print("Loading model...")
model = joblib.load(MODEL_PATH)

print("Loading official test split...")
dataset = load_dataset(
    "Navyasri17/phishing_emails-data",
    split="test"
)

df = dataset.to_pandas()

df = df[["text", "email_type"]].dropna()

df["email_type"] = df["email_type"].str.strip().str.lower()

label_map = {
    "safe email": 0,
    "phishing email": 1
}

df["label"] = df["email_type"].map(label_map)
df = df.dropna(subset=["label"])

X_test = df["text"].astype(str)
y_test = df["label"].astype(int)

print("Test samples:", len(df))

predictions = model.predict(X_test)

accuracy = accuracy_score(y_test, predictions)

print("\nExternal Test Accuracy:", round(accuracy * 100, 2), "%")

print("\nClassification Report:")
print(classification_report(y_test, predictions))

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, predictions))