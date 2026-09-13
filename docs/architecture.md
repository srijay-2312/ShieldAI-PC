# ShieldAI PC Architecture



## Overview



ShieldAI PC is an offline cybersecurity assistant with three core modules:



1. Message Scanner

2. Hybrid URL Scanner

3. Security Assistant



---



## Architecture



```text

                     User

                       |

                       v

             ShieldAI PC Desktop App

                       |

        +--------------+---------------+

        |                              |

        v                              v

 Message Scanner                 URL Scanner

        |                              |

        v                     +--------+--------+

 DistilBERT V2                |                 |

        |                     v                 v

   ONNX Runtime        ML URL Classifier   Heuristic Engine

        |                     |                 |

        v                     +--------+--------+

Phishing Probability                   |

                                       v

                              Hybrid Risk Score



                       +

                       |

                       v

               Security Assistant

                       |

                       v

              Offline Guidance Engine

```



---



## Message Scanner Flow



```text

User Message / Email / SMS

          |

          v

      Tokenizer

          |

          v

   DistilBERT V2

          |

          v

    ONNX Runtime

          |

          v

Phishing Probability

          |

          v

SAFE / SUSPICIOUS / PHISHING

```



The Message Scanner uses a fine-tuned DistilBERT model exported to ONNX for local inference.



---



## URL Scanner Flow



```text

                 URL

                  |

          +-------+-------+

          |               |

          v               v

   ML Classifier    Heuristic Analyzer

          |               |

          +-------+-------+

                  |

                  v

        Hybrid Risk Score

                  |

                  v

LOW RISK / SUSPICIOUS / DANGEROUS

```



The URL Scanner combines machine-learning predictions with explainable cybersecurity heuristics.



### ML Component



```text

URL

 |

 v

Character TF-IDF

 |

 v

Logistic Regression

 |

 v

Malicious Probability

```



### Heuristic Component



The heuristic engine checks for:



- Missing HTTPS

- IP-address-based URLs

- Excessive subdomains

- Multiple hyphens

- Suspicious keywords

- URL shorteners

- Suspicious top-level domains

- Encoded characters

- Unusual URL structures



---



## Hybrid Risk Formula



```text

Final Risk Score =

(ML Malicious Probability x 0.70)

+

(Heuristic Risk Score x 0.30)

```



This approach combines learned malicious URL patterns with explainable security rules.



---



## Security Assistant Flow



```text

User Security Question

          |

          v

 Offline Intent Detection

          |

          v

Cybersecurity Guidance Rules

          |

          v

   Security Recommendation

```



The Security Assistant provides local guidance for:



- Phishing

- OTP scams

- Suspicious URLs

- Strong passwords

- Compromised passwords

- Banking and UPI scams

- Malware

- Fake technical support

- Remote-access scams

- General cybersecurity safety



No external AI API is required.



---



## Snapdragon Deployment Validation



The final DistilBERT V2 phishing model was compiled and profiled using Qualcomm AI Hub.



### Target



```text

Device : Snapdragon X Elite CRD

OS     : Windows 11

Compute: NPU

```



### Profiling Results



```text

Estimated inference time : ~3.38 ms

Peak memory              : 165,093,376 bytes

First model load         : ~6.18 seconds

Warm model load          : ~0.77 seconds

Compute unit             : NPU

```



---



## Development Environment



The project was developed on a standard x64 Windows laptop.



Local application inference currently uses:



```text

ONNX Runtime

CPUExecutionProvider

```



Snapdragon NPU compatibility was validated using Qualcomm AI Hub.



---



## Design Goals



ShieldAI PC is designed around:



- Offline operation

- User privacy

- Fast local inference

- Explainable threat detection

- Low cloud dependency

- Snapdragon AI PC optimization



