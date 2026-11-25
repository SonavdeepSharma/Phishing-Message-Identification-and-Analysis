# Phishing Message Identification and Analysis System

A cybersecurity project that analyses email messages for phishing indicators using explainable rule-based risk scoring.

## Objective

Identify suspicious characteristics in emails, calculate a risk score, and classify each message as **Phishing, Legitimate, or Needs Review**.

## Project Status

Phase 1 (repository setup) is in progress. The project currently contains the planning documents, a small development dataset, and the folder structure. The detection logic and Streamlit application have not been implemented yet.

## Planned Features

- Analyse one email (sender, subject, and body)
- Detect suspicious keywords, urgency, threats, and sensitive information requests
- Analyse URLs and sender characteristics
- Calculate an explainable risk score and show which indicators contributed
- Classify each email as Phishing, Legitimate, or Needs Review
- Analyse a CSV dataset and compare actual and predicted labels
- Display a dashboard with charts and statistics
- Calculate accuracy, precision, recall, and F1-score
- Download analysis results

This project uses rule-based scoring. It does not use machine learning.

## Technologies

- Python
- Streamlit
- Pandas
- Plotly
- Git and GitHub

## Dataset

`dataset/phishing_dataset.csv` contains 10 synthetic emails: 5 Phishing and 5 Legitimate. All sender domains use the reserved `.example` domain, so no real organisation or person is represented.

The dataset is too small for reliable evaluation. Results on it are illustrative only.

## Project Structure

```text
Phishing-Message-Identification-and-Analysis/
├── dataset/
│   └── phishing_dataset.csv
├── src/
│   └── __init__.py
├── tests/
│   └── .gitkeep
├── docs/
│   └── .gitkeep
├── screenshots/
│   └── .gitkeep
├── app.py (planned)
├── requirements.txt
├── .gitignore
└── README.md
```

## Setup and Usage

Not available yet. Setup instructions will be added when the application is implemented.

## Disclaimer

This project is for educational purposes. Its heuristic risk score does not guarantee that a message is safe or malicious.

## Author

Sakshi Kumari  
B.Tech Computer Science, UPES  
Course: Cryptography and Network Security – Project-Based Learning