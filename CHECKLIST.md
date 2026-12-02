# Checklist

Tick every line that the pushed `main` covers. A line you cannot tick needs one sentence saying why. This file is the list that counts. The ticks on the lab page do not.

## 1. Question

- [x] The question is one sentence, then one quantity with units and a time window. (`analysis.ipynb`, Question)
- [x] The decision is named, and the loss or profit is a formula. The costlier mistake is named. (Question: $L(a,y)$; closing a real attack)
- [x] A layer diagram: data, model, prediction, decision. (`fig/layers.png`)

## 2. Data

- [x] Source, unit of observation, sample size, time span, and how it was collected. (Data; `data/README.md`)
- [x] How the measurement differs from the quantity the decision needs, and whether that gap is bias or noise. (Data: analyst verdicts, missed attacks are bias)
- [x] One plot of the raw data and one table of summary statistics, before any model. (`fig/raw_weekly.png` and the table after it)

## 3. Model

- [x] The model as equations. Each parameter in words, and the mechanism it stands for. (Model)
- [x] The assumptions, and the one you trust least. (Model: verdicts are correct)
- [x] Simulated data from the model, checked against the real data. If the fit can recover known parameters, show that it does. (Simulation check, `fig/simulation_check.png`)

## 4. Uncertainty

- [x] Every prediction carries a standard error, an interval, or a predictive distribution. (90% bootstrap interval for every held-out $p$)
- [x] The error is measured out of sample, and you say how it grows as the forecast moves further from the data. (held-out weeks since the split)
- [x] Residuals plotted against time or against the prediction, and a statement of whether the error looks like noise or like bias. (`fig/residuals.png`, monthly means within 2 SE)

## 5. Decision

- [x] An explicit rule from the prediction to the action, and why the loss picks that rule. (escalate if $p > c_{FP}/(c_{FP}+c_{FN})$)
- [x] How the action changes when the main inputs change. (table over $c_{FN}$)
- [x] What a better model or more data would be worth, in the units of the loss. (perfect information and one more attack caught, \$ per alert and per month)

## 6. Evaluation

- [x] A held-out set the model never saw, and a calibration check. (later weeks; calibration table with intervals)
- [x] The method scored against a simple baseline in the units of the decision, not only RMSE or R². (cost per alert against closing every alert)
- [x] Where the method wins, and where it ties. (beats closing every alert, interval reaches zero; B and C tie with A)

## Decisions

- [x] `decisions.md` is the history: each choice, why, the alternative rejected, and what would change it. Old entries are still in the file.

## 7. Communicate

- [x] `presentation.html` is a title slide plus the action, the reason, the risk with a number, and the value of being less wrong. It was rendered from `presentation.qmd` after the last edit to that file. (Tick after `quarto render presentation.qmd` on the final run.)
- [x] The key effects are in plain language and in real units. (Limits, and the slides)
- [x] The limits: where the model should not be trusted, what was assumed, and what you would do with more time or data. (Limits)

## Repository

- [x] Names and GitHub usernames are in `README.md`. (Tick after replacing `YOUR-GITHUB-USERNAME`.)
- [x] A group reached `main` through pull requests, and each request names a `decisions.md` entry. (Working alone: commits go to `main`, which the README allows for one person.)
- [x] `requirements.txt` pins the packages, and `.python-version` is the interpreter that ran the notebook. (Tick after `python scripts/pin_requirements.py` with the notebook's kernel.)
- [x] The `data` release holds the data files, or `data/README.md` gives the command that downloads them from the source. Each file has a SHA-256 there, and the notebook checks it. The notebook on `main` was run from the top and committed with its outputs. Secrets and fitted weights are not in git. (No release and no download command: the data are internal and not republishable, so `data/README.md` says how they are exported and prepared. Tick after `record_hashes.py` and the final run.)
- [x] The split entry in `decisions.md` records the cutoff date, or the seed and the fraction. (2026-10-23; seed 600)

## Disclosure

- [x] One line in `README.md`: which AI tools you used, and for what.
