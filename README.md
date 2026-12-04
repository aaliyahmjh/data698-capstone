# When Severity Does Not Equal Risk

### A Longitudinal Analysis of Vulnerability Severity and Real-World Exploitation

This repository contains my Master's Research Capstone project for DATA 698 in the CUNY School of Professional Studies M.S. in Data Science program.

## Project Overview

Organizations commonly use the Common Vulnerability Scoring System (CVSS) to help prioritize software vulnerabilities for remediation. CVSS measures the technical severity of a vulnerability on a scale from 0 to 10, but technical severity does not necessarily reflect whether a vulnerability is being exploited in the real world.

This project compares CVSS severity with documented real-world exploitation (listing in the CISA KEV catalog) for CVEs published 2020–2026. It uses **all** CVSS 3.x CVEs as the base population, not only known-exploited ones, so exploitation rates can be compared across severity levels and technical characteristics.

## Research Questions

1. To what extent do known-exploited vulnerabilities fall below commonly used CVSS thresholds (7.0, 8.0, 9.0)?
2. How does the rate of documented exploitation (KEV listing) vary across CVSS scores and severity bands, using all CVEs as the base population?
3. Which CVSS technical characteristics (all eight base metrics) are associated with higher odds of KEV listing, and do they interact?
4. Where does CVSS ordering disagree with observed exploitation rates, for example higher-scored classes of vulnerabilities with lower KEV rates than lower-scored ones?

The analysis also explores how CVSS compares with EPSS, how weakness types (CWE) and vendors differ, and how patterns vary by publication year.

## Approach

- **Population:** 224,590 CVSS 3.0/3.1 CVEs (1,137 listed in KEV), after excluding rejected records.
- **Classes:** CVEs are grouped into 1,470 unique combinations of the eight CVSS base metrics. Each class has one CVSS score and an observed KEV rate.
- **Primary model:** a grouped binomial logistic regression of KEV counts per class on the eight metrics (year left out; used only as a sensitivity check), followed by tests for interactions, held-out evaluation, and a class-level comparison of CVSS ordering against observed KEV rates.
- **Descriptive analysis:** threshold coverage, EPSS snapshot comparison, CWE and vendor profiles, and year trends.

## Data Sources

The project combines three public cybersecurity data sources:

### National Vulnerability Database (NVD)

NVD vulnerability records from 2020–2026 provide CVE identifiers, CVSS scores, CVSS metrics, CWE classifications, publication dates, and other vulnerability characteristics.

### CISA Known Exploited Vulnerabilities (KEV) Catalog

The KEV catalog identifies vulnerabilities that have evidence of exploitation in the wild. CVEs appearing in KEV are treated as vulnerabilities with documented real-world exploitation.

Absence from KEV is **not** interpreted as proof that a vulnerability has never been exploited.

### Exploit Prediction Scoring System (EPSS)

EPSS provides an estimate of the probability that a vulnerability will be exploited. A single EPSS snapshot (September 2, 2026) is used as a descriptive comparison with CVSS severity and KEV status. It is not a historical score.

## Repository Structure

```text
data698-capstone/
├── data/
│   ├── raw/              # Original NVD, KEV, and EPSS data
│   └── processed/        # Master analytical dataset
│
├── notebooks/
│   ├── data_preparation.ipynb       # Builds the master dataset
│   ├── core_eda.ipynb               # Descriptive analysis: KEV profile, EPSS, CWE/vendor, year trend
│   ├── exploitation_modeling.ipynb  # Primary analysis: class-level KEV model
│   └── feasibility_eda.ipynb        # Early feasibility exploration
│
├── dashboard/            # Streamlit dashboard (app.py, requirements.txt, data/)
├── figures/              # Figures generated during analysis
├── results/              # Statistical and modeling outputs
├── docs/                 # Capstone papers and presentation materials
├── requirements.txt      # Environment for the notebooks
├── .gitignore
└── README.md
```

## Reproducing the results

**Environment:** Python 3.12; `pip install -r requirements.txt`
(the dashboard has its own `dashboard/requirements.txt`).

**Raw data** (place in `data/raw/`):
- `nvdcve-2.0-2020.json.zip` through `nvdcve-2.0-2026.json.zip` (NVD CVE feeds, 2020–2026)
- `known_exploited_vulnerabilities.csv` (CISA KEV catalog)
- `epss_scores-2026-09-02.csv.gz` (EPSS snapshot, Sept 2, 2026)

**Run the notebooks in this order** (Restart & Run All in each):
1. `notebooks/data_preparation.ipynb` builds `data/processed/master_vulnerability_dataset.csv`
2. `notebooks/core_eda.ipynb` covers descriptive analysis, EPSS, CWE/vendor, year trend and the dashboard export
3. `notebooks/exploitation_modeling.ipynb` is the class-level exploitation model (primary analysis)

Results are written to `results/` and `figures/`. The git tag `freeze-2026-12-03` marks the frozen version used in the paper.

## Dashboard

An interactive Streamlit dashboard lets you explore KEV severity, EPSS, year, and CWE/vendor patterns at a user-selected CVSS cutoff.

```bash
pip install -r dashboard/requirements.txt
cd dashboard
streamlit run app.py
```

The dashboard reads the exported files in `dashboard/data/`, which are created by `core_eda.ipynb`.

## Limitations

- KEV listing is a proxy for documented exploitation, not a complete measure of it. CISA decides what is cataloged.
- Results describe associations in the data, not causal effects or future exploitation.
- EPSS is a single snapshot taken after the KEV listings, so it is used descriptively only.
- Newer CVEs have had less time to be added to KEV, and 2026 is a partial year.
