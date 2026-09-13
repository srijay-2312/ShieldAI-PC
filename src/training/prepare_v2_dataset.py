import pandas as pd
from datasets import load_dataset
from pathlib import Path

EMAIL_PATH = Path("data/phishing_messages.csv")
OUTPUT_PATH = Path("data/phishing_messages_v2.csv")

print("Loading local email dataset...")

email_df = pd.read_csv(EMAIL_PATH)

email_df = email_df[["text", "label"]].dropna()
email_df["text"] = email_df["text"].astype(str)
email_df["label"] = email_df["label"].astype(int)

print("Email samples:", len(email_df))
print(email_df["label"].value_counts())


print("\nLoading SMS smishing dataset...")

sms_df = load_dataset(
    "shariul-islam/bengali-sms-smishing-dataset",
    split="train"
).to_pandas()

sms_df = sms_df[["text", "label"]].dropna()

sms_df["label"] = sms_df["label"].str.strip().str.lower()

# Keep only clear safe/phishing classes.
sms_df = sms_df[sms_df["label"].isin(["normal", "smish"])].copy()

label_map = {
    "normal": 0,
    "smish": 1
}

sms_df["label"] = sms_df["label"].map(label_map).astype(int)
sms_df["text"] = sms_df["text"].astype(str)

print("\nSMS samples after removing promo:")
print(sms_df["label"].value_counts())


print("\nCombining datasets...")

combined = pd.concat(
    [email_df, sms_df],
    ignore_index=True
)

combined["text"] = combined["text"].str.strip()

combined = combined[
    combined["text"].str.len() > 5
]

combined = combined.drop_duplicates(
    subset=["text"]
)

combined = combined.sample(
    frac=1,
    random_state=42
).reset_index(drop=True)

OUTPUT_PATH.parent.mkdir(
    parents=True,
    exist_ok=True
)

combined.to_csv(
    OUTPUT_PATH,
    index=False
)

print("\nV2 dataset created successfully.")
print("Saved to:", OUTPUT_PATH)
print("Total samples:", len(combined))

print("\nFinal label distribution:")
print(combined["label"].value_counts())