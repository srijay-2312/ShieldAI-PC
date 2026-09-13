import pandas as pd
import joblib

from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix,
)


DATA_PATH = Path("data/url_binary_dataset.csv")
MODEL_PATH = Path("models/url_classifier.pkl")


print("Loading URL dataset...")

df = pd.read_csv(DATA_PATH)

df = df.dropna(
    subset=["url", "label"]
)

df["url"] = df["url"].astype(str)
df["label"] = df["label"].astype(int)

print("Dataset size:", len(df))

print("\nLabel distribution:")
print(df["label"].value_counts())


X_train, X_test, y_train, y_test = train_test_split(
    df["url"],
    df["label"],
    test_size=0.2,
    random_state=42,
    stratify=df["label"]
)


print("\nTraining samples:", len(X_train))
print("Testing samples:", len(X_test))


pipeline = Pipeline(
    [
        (
            "tfidf",
            TfidfVectorizer(
                analyzer="char",
                ngram_range=(3, 5),
                min_df=2,
                max_features=100000,
                lowercase=True,
                sublinear_tf=True,
            ),
        ),
        (
            "classifier",
            LogisticRegression(
                max_iter=1000,
                class_weight="balanced",
                solver="liblinear",
                random_state=42,
            ),
        ),
    ]
)


print("\nTraining URL classifier...")

pipeline.fit(
    X_train,
    y_train
)


print("\nEvaluating...")

predictions = pipeline.predict(
    X_test
)


accuracy = accuracy_score(
    y_test,
    predictions
)

precision = precision_score(
    y_test,
    predictions
)

recall = recall_score(
    y_test,
    predictions
)

f1 = f1_score(
    y_test,
    predictions
)


print("\nResults")
print("-------")

print(
    f"Accuracy : {accuracy * 100:.2f}%"
)

print(
    f"Precision: {precision * 100:.2f}%"
)

print(
    f"Recall   : {recall * 100:.2f}%"
)

print(
    f"F1 Score : {f1 * 100:.2f}%"
)


print("\nClassification Report:")
print(
    classification_report(
        y_test,
        predictions,
        target_names=[
            "Benign",
            "Malicious"
        ]
    )
)


print("Confusion Matrix:")
print(
    confusion_matrix(
        y_test,
        predictions
    )
)


MODEL_PATH.parent.mkdir(
    parents=True,
    exist_ok=True
)

joblib.dump(
    pipeline,
    MODEL_PATH,
    compress=3
)


print("\nModel saved to:")
print(
    MODEL_PATH
)