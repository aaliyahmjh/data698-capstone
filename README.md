# When Severity Does Not Equal Risk

### A Longitudinal Analysis of Vulnerability Severity and Real-World Exploitation

This repository contains my Master's Research Capstone project for DATA 698 in the CUNY School of Professional Studies M.S. in Data Science program.

**Author:** Aaliyah John-Harry
**Interactive Dashboard:** [severity-vs-exploitation.streamlit.app](https://severity-vs-exploitation.streamlit.app/)

## Project Overview

Organizations commonly use the Common Vulnerability Scoring System (CVSS) to prioritize software vulnerabilities for remediation. CVSS measures the technical severity of a vulnerability on a scale from 0 to 10, but technical severity does not necessarily reflect whether a vulnerability is being exploited in the real world.

This project examines the relationship between CVSS severity and documented real-world exploitation, as indicated by inclusion in the Cybersecurity and Infrastructure Security Agency (CISA) Known Exploited Vulnerabilities (KEV) Catalog, for vulnerabilities published between 2020 and 2026.

Rather than focusing exclusively on known-exploited vulnerabilities, the primary analysis includes the full population of vulnerabilities with complete CVSS 3.x metrics. This allows documented exploitation rates to be compared across severity levels and technical characteristics.

The objective is to evaluate the limitations of severity-based vulnerability prioritization and determine whether individual CVSS metrics and supplementary exploitation intelligence can support more effective remediation decisions.

## Research Questions

1. To what extent do known-exploited vulnerabilities fall below commonly used CVSS thresholds of 7.0, 8.0, and 9.0?
2. How does the rate of documented exploitation vary across CVSS scores and severity bands when the full analytical population is considered?
3. Which individual CVSS base metrics are associated with higher odds of KEV membership, and how do these characteristics interact?
4. Where does CVSS severity ordering disagree with observed exploitation rates, such as when lower-scoring vulnerability classes have higher KEV membership rates than higher-scoring classes?
5. Can prioritization based on individual CVSS metrics identify more known-exploited vulnerabilities than CVSS severity alone when the same number of vulnerabilities is prioritized?

Supplementary analyses examine the relationship between CVSS and EPSS, differences across weakness types and vendors, and changes in documented exploitation patterns by publication year.

## Data Sources

The project combines three publicly available cybersecurity data sources.

### National Vulnerability Database (NVD)

NVD vulnerability records from 2020–2026 provide Common Vulnerabilities and Exposures (CVE) identifiers, CVSS scores, individual CVSS metrics, Common Weakness Enumeration (CWE) classifications, publication dates, and affected product and vendor information.

Source: [National Vulnerability Database](https://nvd.nist.gov/)

### CISA Known Exploited Vulnerabilities (KEV) Catalog

The KEV Catalog identifies vulnerabilities with evidence of exploitation in the wild. CVEs appearing in the catalog are treated as vulnerabilities with documented real-world exploitation.

Absence from KEV is not interpreted as proof that a vulnerability has never been exploited.

Source: [CISA KEV Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

### Exploit Prediction Scoring System (EPSS)

EPSS estimates the probability that a published vulnerability will be exploited in the wild within the next 30 days.

A single EPSS snapshot from September 2, 2026, is used to compare exploitation-related rankings with CVSS severity and KEV membership. Because historical EPSS scores are not included, this comparison is descriptive rather than a prospective evaluation of predictive performance.

Source: [FIRST EPSS](https://www.first.org/epss/)

## Dataset Summary

| Dataset | Vulnerabilities |
|---|---:|
| Original NVD records | 239,942 |
| Rejected CVE records | 7,820 |
| Non-rejected CVE records | 232,122 |
| Vulnerabilities with available CVSS scores | 230,040 |
| Primary CVSS 3.x analytical population | 224,590 |
| Total KEV-listed vulnerabilities | 1,139 |
| KEVs with available CVSS scores | 1,138 |
| KEVs in the primary analytical population | 1,137 |
| Unique CVSS 3.x metric combinations | 1,470 |

The primary statistical analysis is restricted to vulnerabilities with complete CVSS 3.0 or 3.1 base metrics to maintain consistency across the study period.

The 2026 publication cohort represents a partial year.

## Methodology

### Data Preparation

- Extract and consolidate NVD vulnerability records published between 2020 and 2026.
- Merge NVD records with the CISA KEV Catalog and EPSS snapshot using CVE identifiers.
- Exclude records marked as rejected in NVD from the analytical population.
- Extract CVSS scores, scoring sources, vector strings, and individual base metrics.
- Construct the primary analytical population using complete CVSS 3.x records.
- Define KEV membership as a binary outcome indicating documented exploitation.

### Exploratory Data Analysis

- Compare CVSS severity distributions and KEV membership rates.
- Evaluate known-exploited vulnerabilities falling below selected CVSS thresholds.
- Examine differences across publication years, weakness types, and vendors.
- Compare EPSS scores and percentiles across KEV and non-KEV vulnerabilities.
- Assess the sensitivity of observed patterns to alternative thresholds and dataset restrictions.

### Statistical Modeling

Vulnerabilities are grouped into 1,470 unique combinations of the eight CVSS 3.x base metrics:

- Attack Vector (AV)
- Attack Complexity (AC)
- Privileges Required (PR)
- User Interaction (UI)
- Scope (S)
- Confidentiality Impact (C)
- Integrity Impact (I)
- Availability Impact (A)

Each vulnerability class contains the total number of CVEs, the number listed in KEV, the observed KEV membership rate, and the corresponding CVSS base score.

Grouped binomial logistic regression is used to examine associations between these technical characteristics and KEV membership.

The modeling framework includes an intercept-only model, a CVSS score-only model, an additive model using all eight base metrics, a model incorporating the interaction between attack vector and privileges required, and a model incorporating six selected pairwise interactions.

Model evaluation includes:

- Akaike Information Criterion (AIC)
- Bayesian Information Criterion (BIC)
- McFadden's pseudo-R²
- Adjusted odds ratios and confidence intervals
- Likelihood-ratio tests
- Multiple-testing adjustments
- Residual deviance and Pearson dispersion
- Calibration analysis
- Five-fold stratified cross-validation
- ROC-AUC, average precision, log loss, and Brier score

Additional analyses evaluate statistically significant disagreements between CVSS severity ordering and observed class-level KEV membership rates.

Sensitivity analyses examine whether the main findings remain consistent when restricting the dataset to CVSS 3.1, using only NVD-assigned scores, or accounting for publication year.

### Prioritization Analysis

CVSS-based prioritization is compared with regression-based rankings at equivalent workloads.

Workload is defined as the number or percentage of vulnerabilities prioritized, while KEV coverage is defined as the percentage of known-exploited vulnerabilities identified by each prioritization approach.

These comparisons evaluate retrospective identification of documented exploitation rather than future exploitation prediction.

## Key Findings

### Severity and Documented Exploitation

Critical vulnerabilities are approximately four times as likely to appear in the KEV Catalog as non-critical vulnerabilities. However, non-critical vulnerabilities account for 61.0% of all known-exploited vulnerabilities in the primary analytical population.

| CVSS Threshold | Vulnerabilities Prioritized | KEV Coverage | KEVs Below Threshold |
|---|---:|---:|---:|
| ≥ 7.0 | 53.4% | 87.9% | 12.1% |
| ≥ 8.0 | 27.4% | 58.3% | 41.7% |
| ≥ 9.0 | 13.9% | 39.0% | 61.0% |

These findings demonstrate the trade-off between reducing remediation workload and identifying known-exploited vulnerabilities.

### Individual CVSS Metrics

Privileges required, confidentiality impact, and integrity impact contribute the most to the fit of the additive logistic regression model. Availability impact contributes the least.

Using individual CVSS metrics improves model fit and modestly improves held-out ranking performance compared with using the overall CVSS score alone.

The analysis also identifies interactions between technical characteristics, particularly attack vector and privileges required, suggesting that their associations with documented exploitation depend on how these characteristics occur together.

### Severity Ranking Inversions

Five statistically significant class-level ranking inversions are identified after adjusting for multiple comparisons.

One notable example involves two vulnerability classes with otherwise identical CVSS base metrics:

| Attack Vector | CVSS Score | Observed KEV Rate |
|---|---:|---:|
| Network | 8.8 | 0.58% |
| Local | 7.8 | 1.08% |

Despite receiving a lower severity score, the Local attack vector class has approximately 1.87 times the observed KEV membership rate of the Network attack vector class.

This illustrates how CVSS severity ordering may differ from observed exploitation patterns.

### Prioritization at Equivalent Workloads

When prioritizing 27.4% of the analytical population, equivalent to applying a CVSS threshold of 8.0, the following KEV coverage rates are observed:

| Prioritization Method | KEV Coverage |
|---|---:|
| CVSS severity | 58.3% |
| Additive logistic regression | 63.9% |
| Attack vector × privileges required interaction model | 66.4% |

The interaction model identifies approximately 92 additional known-exploited vulnerabilities compared with CVSS-based prioritization at the same workload.

Equivalent workloads refer to the same number of vulnerabilities prioritized and do not necessarily imply equivalent remediation time, cost, or effort.

### EPSS Comparison

CVSS and EPSS have a moderate positive Spearman correlation of 0.361 across the primary analytical population.

Among known-exploited vulnerabilities scoring below 9.0, 73.6% rank within the top 10% of EPSS percentiles. Even among known-exploited vulnerabilities scoring below 7.0, 63.8% fall within this range.

These findings highlight the potential value of incorporating exploitation-related intelligence alongside technical severity. However, the available EPSS snapshot does not establish whether these vulnerabilities could have been identified before exploitation occurred.

### Temporal, Weakness, and Vendor Patterns

The relationship between CVSS severity and documented exploitation varies across weakness types, vendors, and publication years.

The apparent decline over time in the proportion of known-exploited vulnerabilities scoring below 9.0 is no longer statistically significant after excluding the partial 2026 publication cohort.

Weakness and vendor comparisons are descriptive and may be influenced by differences in software usage, product characteristics, vulnerability reporting practices, and KEV Catalog coverage.

## Interactive Dashboard

**Live Dashboard:** [https://severity-vs-exploitation.streamlit.app/](https://severity-vs-exploitation.streamlit.app/)

An interactive dashboard developed using Streamlit and Plotly provides an accessible way to explore the research findings and evaluate different vulnerability prioritization scenarios.

Users can:

- Adjust the CVSS prioritization threshold.
- Select a publication-year range.
- Adjust the minimum number of KEVs included in weakness and vendor comparisons.
- Examine the number and percentage of known-exploited vulnerabilities falling below the selected threshold.
- Compare EPSS rankings between KEV and non-KEV vulnerabilities using consistent severity and publication-year filters.
- Compare alternative prioritization methods at equivalent workloads.
- Download known-exploited vulnerabilities falling below the selected threshold.

### Dashboard Views

| View | Description |
|---|---|
| Scores | Displays the distribution of known-exploited vulnerabilities above and below the selected CVSS threshold. |
| By Year | Examines the percentage of known-exploited vulnerabilities falling below the selected threshold by publication year. |
| EPSS | Compares EPSS percentiles and exploitation probability summaries using the selected severity and publication-year filters. |
| Weakness & Vendor | Explores severity mismatch across CWE categories and affected vendors. |
| Model Comparison | Compares CVSS-based prioritization with the additive regression model and the attack vector × privileges required interaction model at equivalent workloads. |
| About | Provides information about the datasets, methodology, and limitations. |

The descriptive dashboard views use the broader dataset of 1,138 known-exploited vulnerabilities with available CVSS scores.

The Model Comparison view presents fixed results from the primary CVSS 3.x analysis of 224,590 vulnerabilities, including 1,137 KEVs. Sidebar filters do not modify these precomputed model comparison results.

The dashboard is intended as an exploratory and decision-support tool rather than a live vulnerability monitoring system or a tool for predicting future exploitation.

## Repository Structure

    data698-capstone/
    ├── data/
    │   ├── raw/
    │   └── processed/
    │
    ├── notebooks/
    │   ├── data_preparation.ipynb
    │   ├── core_eda.ipynb
    │   ├── exploitation_modeling.ipynb
    │   └── feasibility_eda.ipynb
    │
    ├── dashboard/
    │   ├── app.py
    │   ├── requirements.txt
    │   └── data/
    │       ├── dashboard_kev.csv
    │       ├── dashboard_nonkev.csv.gz
    │       ├── dashboard_nonkev_by_threshold.csv
    │       └── coverage_at_matched_workload.csv
    │
    ├── figures/
    ├── results/
    ├── docs/
    ├── requirements.txt
    ├── .gitignore
    └── README.md

| Directory or File | Purpose |
|---|---|
| `data/raw/` | Original NVD, KEV, and EPSS source files |
| `data/processed/` | Master analytical dataset |
| `data_preparation.ipynb` | Data extraction, cleaning, integration, and preparation |
| `core_eda.ipynb` | Descriptive analysis, supplementary analyses, and dashboard data exports |
| `exploitation_modeling.ipynb` | Primary statistical modeling, validation, sensitivity analysis, and prioritization comparisons |
| `feasibility_eda.ipynb` | Preliminary feasibility exploration |
| `dashboard/` | Streamlit application, dependencies, and supporting datasets |
| `figures/` | Visualizations generated during analysis |
| `results/` | Statistical tables and modeling outputs |
| `docs/` | Reserved for project documentation and presentation materials |

The `dashboard_nonkev_by_threshold.csv` file is retained as a legacy export. The updated dashboard uses `dashboard_nonkev.csv.gz` to support consistent publication-year and severity filtering.

## Reproducing the Results

### 1. Clone the Repository

```bash
git clone https://github.com/aaliyahmjh/data698-capstone.git
cd data698-capstone
```

### 2. Set Up the Environment

Python 3.12.2 was used to develop and execute the analysis.

Install the required Python packages:

```bash
pip install -r requirements.txt
```

The dashboard has a separate requirements file located at `dashboard/requirements.txt`.

### 3. Obtain the Raw Data

Place the following source files in `data/raw/`:

- `nvdcve-2.0-2020.json.zip`
- `nvdcve-2.0-2021.json.zip`
- `nvdcve-2.0-2022.json.zip`
- `nvdcve-2.0-2023.json.zip`
- `nvdcve-2.0-2024.json.zip`
- `nvdcve-2.0-2025.json.zip`
- `nvdcve-2.0-2026.json.zip`
- `known_exploited_vulnerabilities.csv`
- `epss_scores-2026-09-02.csv.gz`

The NVD and CISA KEV datasets were obtained in September 2026. The EPSS dataset represents the September 2, 2026 snapshot.

Reproducing the exact reported results requires the original source snapshots, as updated versions of these datasets may contain additional or revised vulnerability records.

### 4. Execute the Notebooks

Run the following notebooks in order using Restart & Run All:

**Step 1 — Data Preparation**

`notebooks/data_preparation.ipynb`

Builds the integrated master dataset:

`data/processed/master_vulnerability_dataset.csv`

**Step 2 — Exploratory Data Analysis**

`notebooks/core_eda.ipynb`

Performs descriptive analysis, threshold comparisons, EPSS analysis, weakness and vendor comparisons, temporal analysis, and dashboard data exports.

**Step 3 — Exploitation Modeling**

`notebooks/exploitation_modeling.ipynb`

Performs the primary class-level statistical analysis, interaction screening, ranking inversion analysis, cross-validation, sensitivity analysis, and matched-workload comparisons.

Statistical outputs and visualizations are written to `results/` and `figures/`.

The feasibility notebook documents preliminary exploration and is not required to reproduce the final analytical results.

### 5. Update the Dashboard Model Comparison Data

After executing the modeling notebook, copy the generated matched-workload results into the dashboard data directory:

```bash
cp results/coverage_at_matched_workload.csv dashboard/data/
```

The dashboard uses this file to display the precomputed model comparison results.

### 6. Run the Dashboard Locally

From the repository root, install the dashboard dependencies:

```bash
pip install -r dashboard/requirements.txt
```

Launch the application:

```bash
streamlit run dashboard/app.py
```

The dashboard can also be accessed directly through the deployed Streamlit application:

[https://severity-vs-exploitation.streamlit.app/](https://severity-vs-exploitation.streamlit.app/)

### Reproducibility and Version Control

The Git tag `freeze-2026-12-03` identifies the frozen analytical version of the project following a clean Restart & Run All execution of the notebooks and reconciliation of the research results.

To inspect the frozen analytical version:

```bash
git show freeze-2026-12-03
```

Subsequent repository updates include dashboard enhancements, improved EPSS filtering, additional dashboard data exports, and documentation revisions.

## Tools and Technologies

| Technology | Purpose |
|---|---|
| Python | Data preparation, analysis, and modeling |
| pandas | Data manipulation and aggregation |
| NumPy | Numerical computation |
| SciPy | Statistical testing |
| statsmodels | Logistic regression and statistical inference |
| scikit-learn | Cross-validation and model evaluation |
| Matplotlib | Research visualizations |
| Plotly | Interactive visualizations |
| Streamlit | Interactive dashboard development and deployment |
| Jupyter Notebook | Analytical development and reproducibility |
| Git and GitHub | Version control and project documentation |

## Limitations

- KEV membership is a proxy for documented exploitation rather than a complete measure of real-world exploitation.
- Absence from the KEV Catalog does not establish that a vulnerability has never been exploited.
- The regression models identify statistical associations rather than causal relationships.
- Model evaluation is retrospective and does not establish performance in predicting future exploitation.
- Interaction selection was performed before cross-validation, which may result in optimistic performance estimates for the interaction models.
- EPSS is represented by a single snapshot and may incorporate exploitation-related information that overlaps with KEV evidence.
- Newer vulnerabilities have had less time to be exploited, detected, and added to the KEV Catalog.
- The 2026 publication cohort represents a partial year.
- Weakness and vendor comparisons may be influenced by differences in software usage, product characteristics, reporting practices, and catalog coverage.
- Equivalent vulnerability counts do not necessarily represent equivalent remediation costs or resource requirements.
- The analysis does not incorporate organization-specific factors such as asset exposure, business criticality, or compensating security controls.

## Future Research

Potential extensions of this research include:

- Incorporating historical EPSS scores to evaluate prospective exploitation prediction.
- Using temporal validation to assess model performance on newly published vulnerabilities.
- Performing interaction selection within each cross-validation training fold.
- Investigating time-to-exploitation using reliable exploitation event dates and survival analysis.
- Incorporating asset exposure, business criticality, and remediation costs into prioritization models.
- Extending the analysis to CVSS 4.0 as its adoption increases.
- Developing organization-specific vulnerability prioritization frameworks that combine technical severity, exploitation intelligence, and operational context.

## Conclusion

The findings demonstrate that technical severity and documented real-world exploitation are related but distinct concepts. Although CVSS provides valuable information about the potential technical impact of vulnerabilities, relying exclusively on severity thresholds can overlook a substantial proportion of known-exploited vulnerabilities.

Examining individual CVSS metrics and incorporating exploitation-related intelligence can provide additional context for vulnerability prioritization. The statistical analysis and interactive dashboard demonstrate how these approaches may support more informed remediation decisions without necessarily increasing the number of vulnerabilities prioritized.

The project supports a multidimensional approach to vulnerability management that combines technical severity, documented exploitation, estimated exploitation likelihood, and organizational context.

## Author

**Aaliyah John-Harry**

M.S. in Data Science  
CUNY School of Professional Studies  
DATA 698 - Master's Research Capstone  
Fall 2026

**GitHub:** [aaliyahmjh](https://github.com/aaliyahmjh)
