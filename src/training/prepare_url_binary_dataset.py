from datasets import load_dataset
import pandas as pd
from pathlib import Path

OUTPUT = Path("data/url_binary_dataset.csv")

print("Loading DeepURLBench from cache...")

dataset = load_dataset(
    "DeepInstinct/DeepURLBench",
    split="train"
)

print("Filtering benign URLs...")

benign = dataset.filter(
    lambda x: x["label"] == "benign"
)

print("Filtering malicious URLs...")

malicious = dataset.filter(
    lambda x: x["label"] in ["mal", "phishing", "malware"]
)

print("Benign available:", len(benign))
print("Malicious available:", len(malicious))

# Shuffle before selecting a subset
benign = benign.shuffle(seed=42).select(
    range(min(15000, len(benign)))
)

malicious = malicious.shuffle(seed=42).select(
    range(min(15000, len(malicious)))
)

benign_df = benign.to_pandas()[["url"]]
benign_df["label"] = 0

malicious_df = malicious.to_pandas()[["url"]]
malicious_df["label"] = 1

df = pd.concat(
    [benign_df, malicious_df],
    ignore_index=True
)

df = df.dropna(
    subset=["url"]
)

df["url"] = df["url"].astype(str).str.strip()

df = df[
    df["url"].str.len() > 3
]

df = df.drop_duplicates(
    subset=["url"]
)

df = df.sample(
    frac=1,
    random_state=42
).reset_index(drop=True)

OUTPUT.parent.mkdir(
    parents=True,
    exist_ok=True
)

df.to_csv(
    OUTPUT,
    index=False
)

print("\nDataset created successfully.")
print("Saved to:", OUTPUT)
print("Shape:", df.shape)

print("\nLabel distribution:")
print(df["label"].value_counts())