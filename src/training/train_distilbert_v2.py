import pandas as pd
import torch

from pathlib import Path
from datasets import Dataset
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_recall_fscore_support
from transformers import (
    AutoTokenizer,
    AutoModelForSequenceClassification,
    TrainingArguments,
    Trainer
)

DATA_PATH = Path("data/phishing_messages_v2.csv")
MODEL_DIR = Path("models/distilbert-phishing-v2")

MODEL_NAME = "distilbert-base-uncased"

print("Loading V2 dataset...")

df = pd.read_csv(DATA_PATH)

# Use a practical balanced subset first
safe = df[df["label"] == 0].sample(
    n=min(4000, len(df[df["label"] == 0])),
    random_state=42
)

phishing = df[df["label"] == 1].sample(
    n=min(4000, len(df[df["label"] == 1])),
    random_state=42
)

df = pd.concat(
    [safe, phishing]
).sample(
    frac=1,
    random_state=42
).reset_index(drop=True)

print("Samples selected:", len(df))
print(df["label"].value_counts())

train_df, test_df = train_test_split(
    df,
    test_size=0.2,
    random_state=42,
    stratify=df["label"]
)

train_dataset = Dataset.from_pandas(
    train_df[["text", "label"]],
    preserve_index=False
)

test_dataset = Dataset.from_pandas(
    test_df[["text", "label"]],
    preserve_index=False
)

print("Loading tokenizer...")

tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME)

def tokenize(batch):
    return tokenizer(
        batch["text"],
        padding="max_length",
        truncation=True,
        max_length=128
    )

print("Tokenizing...")

train_dataset = train_dataset.map(
    tokenize,
    batched=True,
    remove_columns=["text"]
)

test_dataset = test_dataset.map(
    tokenize,
    batched=True,
    remove_columns=["text"]
)

print("Loading model...")

model = AutoModelForSequenceClassification.from_pretrained(
    MODEL_NAME,
    num_labels=2
)

def compute_metrics(eval_pred):
    predictions, labels = eval_pred
    predictions = predictions.argmax(axis=-1)

    precision, recall, f1, _ = precision_recall_fscore_support(
        labels,
        predictions,
        average="binary"
    )

    accuracy = accuracy_score(labels, predictions)

    return {
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1
    }

training_args = TrainingArguments(
    output_dir="models/distilbert-training-v2",
    num_train_epochs=1,
    per_device_train_batch_size=8,
    per_device_eval_batch_size=8,
    learning_rate=2e-5,
    weight_decay=0.01,
    logging_steps=100,
    save_strategy="epoch",
    report_to="none"
)

trainer = Trainer(
    model=model,
    args=training_args,
    train_dataset=train_dataset,
    eval_dataset=test_dataset,
    compute_metrics=compute_metrics
)

print("\nStarting V2 training...")
print("Device:", "GPU" if torch.cuda.is_available() else "CPU")

trainer.train()

print("\nEvaluating V2...")

results = trainer.evaluate()

for key, value in results.items():
    print(f"{key}: {value}")

MODEL_DIR.mkdir(
    parents=True,
    exist_ok=True
)

trainer.save_model(MODEL_DIR)
tokenizer.save_pretrained(MODEL_DIR)

print("\nV2 model saved to:")
print(MODEL_DIR)