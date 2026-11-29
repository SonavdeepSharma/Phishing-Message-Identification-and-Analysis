# Phishing Message Identification and Analysis
### An Explainable Rule-Based Email Detection System

##  Project Overview

Phishing Message Identification and Analysis is a web-based application developed using Python and Streamlit to identify and analyze potentially malicious email messages.

The system examines email sender information, subject lines, message content, and embedded URLs to detect suspicious indicators commonly associated with phishing attacks.

It uses an explainable, rule-based detection approach to calculate a risk score (0–100) and classify emails into three categories:

- **Legitimate** – Low Risk
- **Needs Review** – Medium Risk
- **Phishing** – High Risk

The application also supports batch email analysis through CSV uploads and provides a dataset evaluation dashboard to measure detection performance.

## Project Objectives

- Identify potentially suspicious and fraudulent email messages.
- Analyze sender addresses, subject lines, message content, and URLs.
- Detect urgency, threats, suspicious keywords, and sensitive-information requests.
- Calculate a risk score based on detected indicators.
- Provide understandable explanations for every detection.
- Support bulk email analysis through CSV uploads.
- Evaluate system performance using standard classification metrics.

##  Key Features

### 1. Single Email Analysis
- Enter sender email address, subject, and message body.
- Analyze individual emails for suspicious indicators.
- View the risk score and final classification.
- Understand which indicators contributed to the result.

### 2. Batch CSV Analysis
- Upload a CSV file containing multiple email records.
- Automatically validate and process email data.
- Analyze multiple emails simultaneously.
- View classification summaries and row-wise results.

### 3. Dataset Evaluation
- Evaluate predictions against a labelled sample dataset.
- Calculate Accuracy, Precision, Recall, and F1-score.
- Display a confusion matrix.
- View actual versus predicted class distributions.
- Identify misclassified records.

### 4. CSV Export
- Download batch analysis results.
- Export classification, risk scores, detected indicators, and processing status.
- Export evaluation predictions for further analysis.

##  Detection Methodology

The system follows an explainable, rule-based approach rather than a trained machine learning model.

It examines the following categories:

| Indicator | Description |
|---|---|
| Urgency and Threats | Detects language pressuring users to act immediately. |
| Prize, Payment and Delivery | Identifies suspicious reward, payment, and delivery-related phrases. |
| Sensitive Information Requests | Detects requests for passwords, OTPs, and financial details. |
| Suspicious Sender | Checks sender domains for selected suspicious words. |
| Suspicious URLs | Identifies IP-based URLs and sender-domain mismatches. |

### Risk Classification

| Risk Score | Classification | Risk Level |
|---|---|---|
| 0–29 | Legitimate | Low |
| 30–59 | Needs Review | Medium |
| 60–100 | Phishing | High |

The overall score is capped between 0 and 100. An explicit request for sensitive information triggers a minimum risk score of 60.

##  Technologies Used

- **Python** – Core programming language.
- **Streamlit** – Interactive web application interface.
- **Pandas** – Data processing and CSV handling.
- **CSV** – Dataset storage and result exports.

##  Dataset and Evaluation Results

The supplied evaluation dataset contains 10 synthetic email records:

- 5 Phishing emails
- 5 Legitimate emails
- 10 records evaluated
- 0 records skipped

### Model Evaluation Metrics

| Metric | Result |
|---|---:|
| Accuracy | 90.0% |
| Precision | 100.0% |
| Recall | 80.0% |
| F1-Score | 88.9% |

### Confusion Matrix Results

- True Positives: 4
- False Positives: 0
- True Negatives: 5
- False Negatives: 1

**Note:** These are preliminary results from a small synthetic dataset. They should not be interpreted as evidence of general real-world phishing detection performance.

##  Testing

The project includes automated tests covering:

- Keyword Analysis
- Sender Analysis
- URL Analysis
- Risk Scoring
- Batch Processing
- Dataset Evaluation

**Testing Results:** 255 tests passed and 2 subtests passed.

##  Project Structure

```text
Phishing-Message-Identification-and-Analysis/
│
├── app.py
├── preprocessing.py
├── keyword_analyzer.py
├── sender_analyzer.py
├── url_analyzer.py
├── risk_scoring.py
├── email_classifier.py
├── batch_analyzer.py
├── evaluation.py
│
├── dataset/
│   └── phishing_dataset.csv
│
├── tests/
│
├── requirements.txt
└── README.md
```

##  Installation and Setup

### Step 1: Clone the Repository

```bash
git clone <repository-url>
```

### Step 2: Navigate to the Project Directory

```bash
cd Phishing-Message-Identification-and-Analysis
```

### Step 3: Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 4: Run the Application

```bash
streamlit run app.py
```

The application will open in your browser.

##  Input CSV Format

For batch analysis, upload a CSV file containing these required columns:

```csv
sender,subject,message
```

The application validates the required columns and processes the email records.

##  Future Scope

- Expand the dataset using diverse real-world phishing and legitimate emails.
- Introduce independent training and testing datasets.
- Expand and validate the detection rule library.
- Improve false-positive and false-negative analysis.
- Integrate URL reputation and domain-age checks.
- Explore machine-learning-based phishing detection as a separate extension.

##  Limitations

- The system relies on predefined detection rules.
- New or sophisticated phishing techniques may not always be detected.
- Suspicious sender words and URL mismatches are indicators, not definitive proof of phishing.
- Evaluation results are based on only ten synthetic records.
- The application does not guarantee that an email is safe or malicious.

This project is intended as an educational phishing-analysis tool and should not replace professional email security solutions.

##  Project Team

- Sakshi Kumari
- Sonavdeep Sharma
- Ridhima Rajput

**University:** University of Petroleum and Energy Studies (UPES)  
**Programme:** B.Tech – Computer Science and Engineering (Data Science)  
**Subject:** Cryptography and Network Security  
**Academic Year:** 2026–2027
