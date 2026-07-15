# Security Control Drift & Misconfiguration Detection

A prototype developed during the **48-hour Société Générale Cybersecurity Hackathon** by a **two-member team**.

The project aims to identify security control drift and configuration misconfigurations in enterprise environments. It combines rule-based analysis with machine learning techniques to help security teams detect risky configuration changes, improve compliance visibility, and prioritize remediation efforts.

---

## Project Overview

Enterprise environments contain hundreds of security controls across firewalls, endpoint protection systems, cloud platforms, and monitoring infrastructure. As these configurations evolve over time, unintended changes can introduce security risks and compliance violations.

This project provides a prototype solution that:

- Detects configuration drift from predefined security baselines.
- Identifies potentially risky configuration changes.
- Estimates risk levels using machine learning.
- Generates audit-friendly reports.
- Improves visibility into enterprise security posture.

---

## Key Features

- Baseline configuration comparison
- Configuration drift detection
- Risk scoring and prioritization
- Compliance monitoring
- Explainable machine learning predictions
- Interactive dashboard
- Audit report generation

---

## Technology Stack

### Programming Language

- Python

### Machine Learning

- scikit-learn
- Pandas
- NumPy

### User Interface

- Streamlit

### Data Handling

- JSON
- CSV

---

## Project Structure

```text
security-control-drift-detection
│
├── app.py
├── src/
├── models/
├── data/
├── reports/
├── screenshots/
├── tests/
├── requirements.txt
└── README.md
```

---

## Getting Started

### Clone the repository

```bash
git clone https://github.com/bhoomika2309/security-control-drift-detection.git
```

### Navigate to the project

```bash
cd security-control-drift-detection
```

### Install dependencies

```bash
pip install -r requirements.txt
```

### Run the application

```bash
streamlit run app.py
```

---

## Sample Dataset

The project uses sample datasets representing:

- Baseline security configurations
- Configuration drift events
- Security labels for model training

These datasets are included for demonstration purposes.

---

## Future Improvements

The current implementation serves as the hackathon prototype.

Planned improvements include:

- Real-time log ingestion
- Cloud platform integrations
- REST API support
- Advanced anomaly detection
- Enhanced explainability
- Dashboard improvements
- Deployment on a cloud platform

---

## Acknowledgement

This project was developed during the **48-hour Société Générale Cybersecurity Hackathon** as part of a **two-member team**. The implementation represents the prototype created during the event and will continue to evolve with future enhancements and refinements.

---

## Authors

- Bhoomika
- Team Member
