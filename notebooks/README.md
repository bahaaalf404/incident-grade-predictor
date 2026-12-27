# Notebooks

Layout and names follow [Cookiecutter Data Science](https://cookiecutter-data-science.drivendata.org/): `<step>-<description>.ipynb`, run in order.

| Notebook | What it does | Reads | Writes |
|---|---|---|---|
| **`full-notebook.ipynb`** | **The complete technical report: the three notebooks below in one file** | `data/raw/` | `data/`, `models/` |
| `1.0-eda-cleaning.ipynb` | Data overview, EDA and cleaning of the evidence rows; feature engineering part 1 (one row per incident); EDA on incidents; insights | `data/raw/` | `data/interim/` |
| `2.0-preprocessing.ipynb` | Feature engineering part 2, train/validation split, feature selection, preprocessing and imbalance choices | `data/interim/` | `data/processed/` |
| `3.0-modeling.ipynb` | Base model, four tuned models (logistic regression, SVM, random forest, neural network), comparison, final test, SHAP, conclusion | `data/processed/` | `models/` |

Preprocessing that learns from the data (scaling, target encoding, one-hot encoding) is fitted inside each model's pipeline, on training data only.

Kernel: "Python (incident-grade-predictor notebooks)". Packages: `requirements.txt` in this folder.
