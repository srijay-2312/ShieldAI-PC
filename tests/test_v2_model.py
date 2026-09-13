import torch
from transformers import AutoTokenizer, AutoModelForSequenceClassification

MODEL_PATH = "models/distilbert-phishing-v2"

samples = [
    "Your bank account has been suspended. Click here immediately to verify your password.",
    "Hi, the meeting has been moved to 3 PM tomorrow.",
    "Congratulations! You have won a prize. Click the link and enter your banking details.",
    "Please submit your assignment before Friday.",
    "Your UPI account will be blocked today. Verify immediately using this link.",
    "Can we meet at 10 AM tomorrow for the project discussion?"
]

print("Loading V2 model...")

tokenizer = AutoTokenizer.from_pretrained(MODEL_PATH)

model = AutoModelForSequenceClassification.from_pretrained(MODEL_PATH)
model.eval()

for text in samples:

    inputs = tokenizer(
        text,
        return_tensors="pt",
        truncation=True,
        padding="max_length",
        max_length=128
    )

    inputs.pop("token_type_ids", None)

    with torch.no_grad():
        logits = model(**inputs).logits

    probabilities = torch.softmax(logits, dim=-1)[0]

    safe_prob = probabilities[0].item()
    phishing_prob = probabilities[1].item()

    prediction = "PHISHING" if phishing_prob >= 0.5 else "SAFE"

    print("\n" + "=" * 70)
    print("Text:", text)
    print("Prediction:", prediction)
    print(f"Safe: {safe_prob * 100:.2f}%")
    print(f"Phishing: {phishing_prob * 100:.2f}%")