# Security Control Drift & Misconfiguration Detection System 

Developed during the **48-hour Société Générale Cybersecurity Hackathon** as part of a **two-member team**.

This project focuses on detecting enterprise security control drift, identifying configuration misconfigurations, assessing security risk, and improving compliance visibility using Machine Learning and explainable risk analysis.

An audit-ready security analytics platform that detects risky configuration drift across enterprise controls, separates benign operational changes from dangerous misconfigurations, calculates explainable risk, maps compliance exposure, and recommends remediation.

## Project Overview

Enterprise security controls change continuously through deployments, maintenance, emergency fixes, and manual administration. This project turns raw configuration events into prioritized, explainable alerts using a hybrid approach:

- A Random Forest classifier learns benign and risky change patterns.
- A deterministic risk engine assigns a transparent 0-100 score.
- A compliance engine maps violations to NIST, GDPR, and CIS.
- An explanation engine produces business impact and remediation guidance.
- A Streamlit dashboard provides executive and analyst workflows.

## Architecture

```mermaid
flowchart LR
    A[Baseline JSON] --> D[Validation and Normalization]
    B[Drift Events CSV] --> D
    C[Ground Truth Labels] --> E[Feature Engineering]
    D --> E
    E --> F[Random Forest Pipeline]
    F --> G[Drift Predictions]
    G --> H[Risk Scoring]
    H --> I[Compliance Mapping]
    I --> J[Explanation Engine]
    J --> K[Audit CSV]
    J --> L[Streamlit Dashboard]
```

The persisted sklearn `Pipeline` contains categorical encoding, numeric scaling, and the classifier, which prevents training/inference feature skew.

## Features

- Validates JSON/JSONL baselines and CSV event/label contracts
- Handles missing values and malformed timestamps gracefully
- Engineers approval, severity, change type, control, drift marker, hour, day, and month features
- Reports accuracy, precision, recall, F1, classification report, and confusion matrix
- Scores risk from 0-100 with Low, Medium, High, and Critical categories
- Generates explanations, business impact, remediation, and compliance mappings for every alert
- Provides security health score, compliance score, top 10 risky controls, and risk heatmap
- Supports searchable alert exploration and one-click audit CSV download
- Includes CLI entry points for training, detection, and reporting

## Project Structure

```text
security-control-drift-detection/
├── data/
│   ├── baseline_configs.json
│   ├── config_drift_events.csv
│   └── config_drift_labels.csv
├── models/
│   ├── drift_model.pkl
│   └── model_metrics.json
├── reports/
│   └── audit_report.csv
├── screenshots/
├── src/
│   ├── compliance_engine.py
│   ├── data_ingestion.py
│   ├── drift_detector.py
│   ├── explanation_engine.py
│   ├── features.py
│   ├── report_generator.py
│   ├── risk_engine.py
│   └── train_model.py
├── tests/
├── app.py
├── requirements.txt
└── README.md
```

## Installation

Python 3.11 is recommended.

```bash
cd security-control-drift-detection
python -m venv .venv
# Windows
.venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

Train and evaluate the classifier:

```bash
python src/train_model.py
```

The challenge starter data does not include the advertised labels CSV. On first training, the ingestion layer creates deterministic labels from observable control state, approval, severity, and workflow status, then saves them to `data/config_drift_labels.csv`. Replace that file with reviewed analyst labels in a production workflow.

Run detection and inspect the highest-priority alerts:

```bash
python src/drift_detector.py
```

Generate the audit report:

```bash
python src/report_generator.py
```

Launch the dashboard:

```bash
streamlit run app.py
```

Then open `http://localhost:8501`.

## Explainable AI

The system deliberately separates model confidence from operational risk:

- **ML probability** estimates whether a change resembles historically risky drift.
- **Rule risk score** exposes the exact additive reasons for prioritization.
- **Alert narrative** explains technical cause, business impact, and recommended action.
- **Model metrics** are persisted with the model and displayed in the dashboard.

This hybrid design gives analysts a useful signal while preserving the traceability required for security and audit decisions.

## Risk Model

| Signal | Points |
|---|---:|
| Unapproved change | 40 |
| Critical severity | 40 |
| High severity | 30 |
| Logging disabled | 20 |
| MFA disabled | 20 |
| Encryption weakened | 25 |
| Unapproved network access | 20 |

Scores are capped at 100: Low `0-29`, Medium `30-59`, High `60-79`, Critical `80-100`.

## Compliance Standards

| Drift marker | Compliance impact |
|---|---|
| `LOGGING_DISABLED` | NIST SI-12, GDPR Article 32 |
| `MFA_DISABLED` | NIST CM-3, CIS Controls |
| `ENCRYPTION_WEAK` | NIST SC-13, GDPR Article 32 |
| `PORT_ADDED_UNAPPROVED` | NIST CM-2, CIS Benchmark |

The compliance score is the percentage of analyzed events without a mapped violation. It is a posture indicator, not a certification.

## Dashboard Screenshots

Store submission screenshots in `screenshots/` after launching the dashboard:

- Executive Summary with health and compliance gauges
- Drift Analytics with trends and risk heatmap
- Compliance Dashboard and Alert Explorer

## Production Considerations

- Replace derived labels with analyst-reviewed outcomes and periodically retrain.
- Ingest signed events from SIEM, CSPM, EDR, IAM, and change-management APIs.
- Store baselines and exceptions in a versioned, access-controlled configuration repository.
- Add drift event signatures, immutable audit storage, RBAC, SSO, and tenant isolation.
- Monitor model drift, calibration, false-positive rates, and control coverage.
- Require human approval before any automated remediation.

## Future Improvements

- SHAP-based local and global feature attribution
- Streaming event ingestion through Kafka or cloud event buses
- Environment-aware baselines for production, staging, and development
- Natural-language change-ticket analysis and exception expiry tracking
- ServiceNow/Jira ticket creation and Slack/Teams alerting
- Terraform/Ansible remediation pull requests with approval gates
- Time-aware model validation and control-specific classifiers

## Disclaimer

This project supports security prioritization and compliance evidence collection. It does not replace control-owner review, formal risk acceptance, or an independent compliance audit.
