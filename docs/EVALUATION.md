# ShieldAI PC — Evaluation Notes

This document records what the checked-in evaluation code currently measures and what the reported metrics should and should not be taken to mean.

## Message classifier

The DistilBERT V2 training script is `src/training/train_distilbert_v2.py`.

Its current training procedure:

1. Reads `data/phishing_messages_v2.csv`.
2. Samples up to 4,000 safe and 4,000 phishing examples using `random_state=42`.
3. Shuffles the balanced subset.
4. Creates a stratified 80/20 train/test split with `random_state=42`.
5. Fine-tunes `distilbert-base-uncased` for one epoch with a maximum sequence length of 128.
6. Reports accuracy, precision, recall, and F1 from the held-out split.

The README currently reports the following V2 results:

| Metric | Reported value |
|---|---:|
| Accuracy | 99.00% |
| Precision | 99.37% |
| Recall | 98.63% |
| F1 | 99.00% |

These values describe the reported split evaluation, not guaranteed real-world performance. The repository does not currently document a verified deduplication check or an independently collected, untouched external test set for this V2 model. Similar or duplicated messages across a random split can inflate scores, so these figures should be presented as preliminary until an independent evaluation is completed.

The six-message script in `tests/test_v2_model.py` is a manual sanity-check script. It prints predictions but does not contain assertions and is not a substitute for a representative test set.

## URL classifier

The README reports a dataset of 29,991 URLs and the following metrics for the URL classifier:

| Metric | Reported value |
|---|---:|
| Accuracy | 88.30% |
| Precision | 93.62% |
| Recall | 82.19% |
| F1 | 87.54% |

The URL scanner combines the classifier output with a heuristic score. Keep the ML-only metrics distinct from the final hybrid score and evaluate the hybrid system separately before describing it as more accurate.

## External evaluation script status

`src/training/evaluate_external_test.py` currently loads `models/phishing_baseline.pkl`. That file is not present in the current repository tree, and the script evaluates an older external email dataset rather than the checked-in DistilBERT V2 model. Treat this script as legacy until its model path, preprocessing, label mapping, and target model are deliberately updated and validated.

## Recommended next evaluation steps

1. Create a deduplicated train/validation/test split before training.
2. Keep the test set untouched until final model selection.
3. Record dataset source, collection date, license, class counts, and preprocessing steps.
4. Evaluate on a separately sourced phishing and benign-message dataset.
5. Report the confusion matrix, per-class precision/recall, F1, and threshold selection.
6. Include false-positive and false-negative examples with sensitive content removed.
7. Re-run evaluation after exporting to ONNX and compare predictions against the PyTorch model.
8. Measure CPU latency on the supported development machine separately from Qualcomm AI Hub/NPU profiling.

## Safe interpretation

ShieldAI is a defensive decision-support prototype. A SAFE result does not prove a message or URL is harmless, and a PHISHING/DANGEROUS result should be reviewed in context. Do not use this prototype as the sole control for financial, enterprise, or incident-response decisions.
