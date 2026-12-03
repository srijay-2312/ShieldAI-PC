# ShieldAI PC



ShieldAI PC is an offline AI-powered cybersecurity assistant designed for Snapdragon PCs.



It helps users detect phishing messages, suspicious URLs, and common cybersecurity threats while keeping analysis local and privacy-focused.



\---



## Project Overview



Users regularly face phishing emails, scam SMS messages, malicious links, fake banking alerts, OTP scams, malware, and remote-support fraud.



Many cybersecurity tools depend heavily on cloud services. ShieldAI PC demonstrates how useful security analysis can be performed locally using efficient AI and machine-learning models.



ShieldAI provides three core modules:



1\. \*\*AI Message Scanner\*\*

2\. \*\*Hybrid URL Scanner\*\*

3\. \*\*Offline Security Assistant\*\*



The phishing model was also compiled and profiled for \*\*Qualcomm Snapdragon X Elite\*\* using Qualcomm AI Hub.



\---



## Core Features



### 1. AI Message Scanner



The Message Scanner analyzes emails, SMS messages, and other text for phishing attempts.



It uses a fine-tuned \*\*DistilBERT V2\*\* model exported to ONNX.



The scanner classifies messages as:



\- SAFE

\- SUSPICIOUS

\- PHISHING



The desktop application performs local inference using ONNX Runtime.



\---



### 2. Hybrid URL Scanner



The URL Scanner combines:



\- Machine-learning classification

\- Explainable security heuristics



The ML model uses:



\- Character-level TF-IDF

\- Logistic Regression



The heuristic engine checks for indicators such as:



\- Missing HTTPS

\- IP-address-based URLs

\- Excessive subdomains

\- Multiple hyphens

\- Suspicious keywords

\- URL shorteners

\- Higher-risk TLDs

\- Encoded characters

\- Unusual URL structures



The final risk score uses:



```text

70% ML malicious probability

+

30% heuristic risk score

```



URLs are classified as:



\- LOW RISK

\- SUSPICIOUS

\- DANGEROUS



\---



### 3. Offline Security Assistant



ShieldAI includes an offline cybersecurity guidance assistant.



It currently provides guidance for:



\- Phishing

\- OTP scams

\- Suspicious URLs

\- Strong passwords

\- Compromised passwords

\- Banking and UPI scams

\- Malware

\- Fake technical support

\- Remote-access scams

\- General cybersecurity safety



The current assistant uses a local rule-based guidance engine and does not require a cloud AI API.



\---



## Architecture



```text

&#x20;                    User

&#x20;                      |

&#x20;                      v

&#x20;            ShieldAI PC Desktop App

&#x20;                      |

&#x20;       +--------------+---------------+

&#x20;       |                              |

&#x20;       v                              v

&#x20;Message Scanner                 URL Scanner

&#x20;       |                              |

&#x20;       v                     +--------+--------+

&#x20;DistilBERT V2                |                 |

&#x20;       |                     v                 v

&#x20;  ONNX Runtime        ML URL Classifier   Heuristic Engine

&#x20;       |                     |                 |

&#x20;       v                     +--------+--------+

Phishing Probability                   |

&#x20;                                      v

&#x20;                             Hybrid Risk Score



&#x20;                      +

&#x20;                      |

&#x20;                      v

&#x20;              Security Assistant

&#x20;                      |

&#x20;                      v

&#x20;             Offline Guidance Engine

```



\---



## Technology Stack



### Programming Language



\- Python 3.10



### Desktop Interface



\- PySide6



### Machine Learning



\- PyTorch

\- Hugging Face Transformers

\- scikit-learn

\- NumPy

\- pandas



### Inference



\- ONNX

\- ONNX Runtime



### Qualcomm Platform



\- Qualcomm AI Hub

\- Snapdragon X Elite CRD



\---



## Message Classification Model



The phishing detector uses a fine-tuned:



```text

DistilBERT

```



The final V2 model was trained using phishing-email and smishing data.



### V2 Evaluation Results



```text

Accuracy : 99.00%

Precision: 99.37%

Recall   : 98.63%

F1 Score : 99.00%

```



### Real-World Sanity Tests



```text

Bank suspension message -> PHISHING

Meeting message         -> SAFE

Prize scam              -> PHISHING

Assignment reminder     -> SAFE

UPI blocked message     -> PHISHING

Project meeting         -> SAFE

```



\---



## URL Classification Model



The URL ML classifier uses:



```text

Character TF-IDF

+

Logistic Regression

```



### Dataset



```text

Total URLs : 29,991



Benign     : 14,997

Malicious  : 14,994

```



### Evaluation Results



```text

Accuracy : 88.30%

Precision: 93.62%

Recall   : 82.19%

F1 Score : 87.54%

```



### Confusion Matrix



```text

\[\[2832  168]

&#x20;\[ 534 2465]]

```



\---



## Hybrid URL Detection



ShieldAI combines ML probability with explainable security heuristics.



### Formula



```text

Final Risk Score =

(ML Probability Ã— 0.70)

+

(Heuristic Score Ã— 0.30)

```



### Malicious Example



```text

URL:

http://secure-bank-login.verify-account-support.xyz/update/login



ML malicious probability : 98.99%

Heuristic risk score     : 57/100

Hybrid risk score        : 86.40/100



Result: DANGEROUS

```



### Safe Example



```text

URL:

https://www.google.com



ML malicious probability : 10.79%

Heuristic risk score     : 0/100

Hybrid risk score        : 7.55/100



Result: LOW RISK

```



\---



## Snapdragon Optimization



The final DistilBERT V2 phishing model was uploaded to Qualcomm AI Hub and compiled for:



```text

Device : Snapdragon X Elite CRD

OS     : Windows 11

```



Qualcomm AI Hub profiling showed NPU execution.



### Snapdragon X Elite Profile



```text

Estimated inference time : 3.38 ms

Peak memory              : 165,093,376 bytes

First model load         : \~6.18 seconds

Warm model load          : \~0.77 seconds

Compute unit             : NPU

```



This demonstrates that the phishing model can be targeted for efficient deployment on Snapdragon-powered PCs.



\---



## Deployment Note



ShieldAI was developed on an x64 Windows laptop rather than a physical Snapdragon PC.



On the development machine:



```text

ONNX Runtime -> CPUExecutionProvider

```



Qualcomm AI Hub was used to compile and profile the phishing model on Snapdragon X Elite hardware.



Therefore:



\- Local development inference currently runs on CPU.

\- Snapdragon deployment capability was validated through Qualcomm AI Hub.

\- Snapdragon X Elite profiling confirmed NPU execution for the compiled phishing model.



\---



## Project Structure



```text

ShieldAI-PC/

|

+---benchmarks/

|   \\---qualcomm/

|       benchmark\_summary\_v2.txt

|       snapdragon\_x\_elite\_profile.txt

|

+---data/

|       phishing\_messages\_v2.csv

|       url\_binary\_dataset.csv

|

+---docs/

|

+---models/

|   |   url\_classifier.pkl

|   |

|   +---distilbert-phishing-v2/

|   |

|   \\---distilbert-phishing-v2-onnx/

|

+---screenshots/

|

+---src/

|   +---inference/

|   |       security\_assistant.py

|   |

|   +---training/

|   |       compile\_qualcomm.py

|   |       evaluate\_external\_test.py

|   |       prepare\_url\_binary\_dataset.py

|   |       prepare\_v2\_dataset.py

|   |       profile\_qualcomm\_v2.py

|   |       train\_distilbert\_v2.py

|   |       train\_url\_classifier.py

|   |

|   \\---ui/

|           app.py

|

\\---tests/

&#x20;       test\_v2\_model.py

```



\---



## Installation



### 1. Create the environment



```cmd

conda create -n snapdragon-ai python=3.10

```



### 2. Activate it



```cmd

conda activate snapdragon-ai

```



### 3. Install dependencies



```cmd

pip install -r requirements.txt

```



\---



## Run ShieldAI



From the project root:



```cmd

python src\\ui\\app.py

```



Expected startup:



```text

Loading ShieldAI phishing model...

Phishing model loaded successfully.

Loading URL ML classifier...

URL ML classifier loaded successfully.

```



\---



## Functional Testing



### Message Scanner



```text

Fake bank account alert -> PHISHING

Normal meeting message  -> SAFE

Prize scam              -> PHISHING

Assignment reminder     -> SAFE

```



### URL Scanner



```text

Google              -> LOW RISK

GitHub              -> LOW RISK

Fake banking URL    -> DANGEROUS

IP-based URL        -> DANGEROUS

Shortened prize URL -> SUSPICIOUS

```



### Security Assistant



Tested topics include:



\- Phishing

\- OTP scams

\- Strong-password guidance

\- Compromised-password recovery

\- Remote-access scams



\---



---

## Screenshots

### Message Scanner — Phishing Detection

![Message Scanner Phishing](screenshots/message_phishing.png)

### Message Scanner — Safe Message

![Message Scanner Safe](screenshots/message_safe.png)

### URL Scanner — Safe URL

![URL Scanner Safe](screenshots/url_safe.png)

### URL Scanner — Dangerous URL

![URL Scanner Dangerous](screenshots/url_dangerous.png)

### URL Scanner — Suspicious URL

![URL Scanner Suspicious](screenshots/url_suspicious.png)

### Security Assistant

![Security Assistant](screenshots/security_assistant.png)



## Privacy



ShieldAI is designed around local processing.



The core application does not require sending user messages or URLs to an external AI service for analysis.



Advantages include:



\- Better privacy

\- Offline availability

\- Reduced cloud dependency

\- Local inference

\- No cloud AI API required for normal application use



\---



## Limitations



Current limitations include:



\- The Security Assistant currently uses rule-based offline guidance instead of a generative language model.

\- URL detection can be improved further using larger and more diverse datasets.

\- The development machine itself is not Snapdragon-based.

\- Snapdragon NPU execution was validated through Qualcomm AI Hub rather than a locally owned physical Snapdragon PC.



\---



## Future Improvements



Potential future enhancements include:



\- Fully on-device generative cybersecurity assistant

\- Multilingual phishing detection

\- Browser integration

\- Email-client integration

\- File and attachment scanning

\- QR-code phishing detection

\- More advanced URL deep-learning models

\- Native Snapdragon runtime integration

\- Continuous threat-model updates



\---



## Project Goal



ShieldAI PC demonstrates how efficient AI and machine-learning models can provide practical, privacy-focused cybersecurity assistance on next-generation AI PCs.



The project combines:



```text

AI phishing detection

+

Hybrid malicious URL analysis

+

Offline cybersecurity guidance

+

Snapdragon NPU deployment validation

```



into one desktop cybersecurity assistant.




## Evaluation notes

See [docs/EVALUATION.md](docs/EVALUATION.md) for the training split details, metric interpretation, limitations of the current manual sanity checks, and the status of the legacy external-evaluation script. Reported model metrics should be treated as preliminary until independently reproduced on a deduplicated, untouched test set.
