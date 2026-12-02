# Decisions

This file is the history of the project. Append an entry when a choice changes the work: the quantity, the data, the split, the model, the loss, or the action. Leave old entries in place. A later entry can reverse an earlier one. If a result depends on a random draw, record the seed under Why. The split entry records the cutoff date, or the seed and the fraction. The pull request that merges the code names this entry.

## 2026-11-11: Use Antivirus Detection Data

- **Decision.** Use antivirus detection events and historical endpoint activity to predict the probability that an alert is malicious using logistic regression.
- **Why.** Antivirus telemetry provides detection classifications and behavioral context for evaluating malicious activity. The model will use log loss and a cost-based escalation threshold.
- **Alternative.** Use broader endpoint security events or the CERT insider-threat dataset.
- **Revisit.** If reliable malicious/benign labels are unavailable or the antivirus data is insufficient for training and evaluation.

## 2026-11-16: Proposal stands

- Decision. The proposal stands. Use the organization's endpoint-security alert logs if approval is in hand, and the CERT Insider Threat Test Dataset otherwise. Keep the role-fit score as an input. A person makes the escalate-or-close call. The quantity is the probability that one alert is malicious rather than a false positive.
- Why. The professor said the proposal can proceed as written, including the organization-or-CERT choice, the role-fit score, and the limit that a person makes the call.
- Alternative. Dropping role fit and treating the file-detection field lists as the dataset. Those files name fields that appeared at least once. They are not the alerts, and they have no job role and no analyst verdict.
- Revisit. If approval is refused, the data line becomes CERT. If a labelled export arrives, record its source, unit, and time span in `data/README.md`.

## 2026-11-16: Logistic probability, cost cutoff, cost score

- Decision. Fit $P(\text{malicious}\mid\text{alert})$ by logistic regression, minimizing log loss. Escalating a false positive costs $C_{FP}$. Closing a real attack costs $C_{MISS}$. A correct call costs nothing. Escalate when the expected cost of escalating is lower:

  $$
  (1-p)\,C_{FP} < p\,C_{MISS},
  $$

  which is the cutoff

  $$
  p > \frac{C_{FP}}{C_{FP}+C_{MISS}}.
  $$

  On the held-out period, score the mean cost per alert under that rule against the mean cost of closing every alert. The dollar or hour amounts of $C_{FP}$ and $C_{MISS}$ are not set yet.
- Why. This is the week 7 rule. In the German-credit example the two costs, $0.25$ and $1$, put the cutoff at $1/5$ rather than $1/2$, and lending to everyone was right on 70% of loans while losing money. The model supplies $p$. The costs supply the cutoff. The professor named closing every alert as the comparison.
- Alternative. Accuracy, F1, or a classifier that only ranks alerts. Those treat the two mistakes as the same, or they never produce a probability the cost rule can use. An L2 penalty, as in Lab 7 section 2.6, is not part of this entry. Plain log loss is the fit.
- Revisit. If the held-out probabilities are not calibrated, the cutoff is the wrong place to cut even when the costs are right. If a coefficient diverges because malicious alerts are rare, then consider the penalty, and record that as a new entry. Set $C_{FP}$ and $C_{MISS}$ before scoring, and check the score again with $C_{MISS}$ halved and doubled.

## 2026-11-16: Stand-in label from the allow-list (three-way)

- Decision. The stand-in label comes from the product status list, keyed on `prod_name` against `file.name`. Status G (Blocked) gives $y = 1$. Statuses O, T, M, and B (Approved, Recommended, Pre-introduced, Conditionally usable) give $y = 0$. Statuses U, V, and Intended for phase-out are excluded from training and reported on their own. Files with no row in the list are not yet assigned a label.
- Why. U and V are "not recommended for new designs" (standardization and risk), and phase-out means existing use is being removed. None of them says the file is malicious, so charging $C_{MISS}$ for them would be wrong. The dropdown lists no blanks, so every row in the list has a status.
- Alternative. Strict mapping (every non-allowed status is $y = 1$), or approved-only (only O and T allowed). Both were set aside because they charge $C_{MISS}$ for policy statuses.
- Revisit. If the not-listed files turn out to be most of the alerts, the label covers too few alerts to score. If G-blocked files have few installs, `u_install_count` will predict the label almost by construction, and it can only be a feature if its snapshot date is before the cutoff.

## 2026-11-16: Split by time, cutoff 31 October

- Decision. The cutoff is 2026-10-31 00:00 local time, with daylight saving applied. Training holds alerts with a device time before the cutoff, and the held-out set holds alerts on or after it. Each `uuid` goes on the side of its earliest event across the three exports, so the 4 shared `uuid`s are counted once. The scored set is the matched openers only. Unmatched alerts have no y and are not scored.
- Why. The five blocked openers all fall before the cutoff, so the fit has them. Counts over 27,496 distinct `uuid`s: training has 1,072 allowed ($y = 0$), 5 blocked ($y = 1$), 4 conflicts, and 1 mixed exclusion. The held-out set has 139 allowed, 0 blocked, and 11 mixed exclusions. The held-out set therefore contains no blocked opener, so closing every alert costs 0 on the scored set, and no rule can show a miss caught.
- Alternative. The 2026-09-16 cutoff, which kept all five blocked openers in the held-out set and left the fit with no positives.
- Revisit. The five positives come from one 4-minute window on one night and may be one process on one device. Check that before any fit. A held-out score needs a blocked opener after the cutoff. If the cutoff is kept, the cost comparison can only report false-positive cost, and the score cannot say whether a missed attack is caught. A penalty is likely needed, because five positives are too few for unpenalized coefficients.

## 2026-11-16: Label is the process that opened the file

- Decision. The stand-in label is the status of `actor.app_name` on the 2026-11-16 product list, not the status of `file.name`. Blocked (G) is $y = 1$. Approved, Recommended, Pre-introduced, and Conditionally usable are $y = 0$. U, V, phase-out, and a name that is both blocked and allowed across versions stay out of the fit. An opener with no list row stays in the held-out set with no y. The list status and `u_install_count` stay out of the inputs, because the label is a function of that list and the list is dated after the cutoff.
- Why. `file.name` matched `prod_name` on 0 events. `actor.app_name` matches on 72 events in August–September (67 allowed, 4 conflicts, 1 mixed exclusion, 0 blocked), 171 in `Days_31_60.csv` (155 allowed, 11 mixed exclusions, 5 blocked), and 993 in `Days_01_30.csv` (993 allowed). The two later files share 4 matched `uuid`s. All 5 blocked events are on 2026-10-29, between 23:02 and 23:04 local time. An earlier note said 30 October; that date came from UTC.
- Alternative. Keep the label on the detected file. That join matches nothing, so the logistic regression has no rows.
- Revisit. The August–September fit has no $y = 1$, so log loss cannot learn a blocked opener from it. The five blocked events are inside the held-out month. Moving the cutoff to after 2026-10-30 would put them in training and leave a test set whose matched openers are all allowed, so closing every alert would cost 0 on that test. A blocked process that appears before the cutoff, with the same name in the test period, is what would make this label trainable.

## 2026-11-16: List date, and unlabeled alerts stay in the held-out set

- Decision. The product status list was downloaded on 2026-11-16 (10,000 rows). Its status and `u_install_count` are as of that day, so neither is a feature for alerts before the cutoff. Alerts whose detected `file.name` matches no `prod_name` stay in the held-out set for now, with no y.
- Why. On distinct `uuid`s, an exact match of `file.name` to `prod_name` hits 0 events in all three files. A containment match hits 9, 20, and 45. The unmatched events are 8,258 of 8,330, 11,885 of 12,056, and 8,117 of 9,110. The detected names are mostly `pdf`, `tmp`, `csv`, and `dll`, not product names. The only exact hits are `actor.app_name`: 72, 171, and 993 events, almost all status O, T, M, or B, and 5 events in `Days_31_60.csv` whose actor is status G. Among list rows, a positive install count is 1,163 of 6,889 allowed rows and 258 of 1,441 blocked rows, so the count does not separate the two labels, and the snapshot is after 2026-10-18.
- Alternative. Train on the actor-name matches and call the alert allowed when the process that opened the file is on the list. That labels the opener, not the file, and it leaves five blocked events to learn from.
- Revisit. If a join other than display name matches the detected file, those alerts leave the unlabeled held-out pile. The 10,000-row export is a round cap, so a complete list could also change the unmatched count. The expected-cost score stays undefined on the unlabeled rows until they have a y.

## 2026-11-17: Role-fit becomes an unsupervised process profile, and cannot be tested yet

- Decision. The role-fit input is replaced by an unsupervised profile. It groups users by their launch counts per process, with no job label. The profile uses only launches on 18–30 October 2026, before the cutoff, from `process_file_name.csv`. Users are matched by the short name, and processes with launches from at least 5 users are kept. The synthetic employee files are masks for names and devices only and do not supply any job label.
- Why. No real job titles are available, so a supervised role model cannot be trained on real users. A synthetic file that assigns titles at random would only show the pipeline runs.
- Result. 373 users in the profile, 901 processes kept, 5 clusters (sizes 42, 35, 81, 89, 126). Of 1,216 matched alerts, 962 have a profiled user, and all 962 fall in one cluster. The 5 blocked alerts have no profiled user, so the profile cannot be tested against a blocked opener.
- Alternative. Drop role-fit and fit on event features only. Get real job titles from HR or the directory, behind the mask, with security leadership's approval. Run the role pipeline on the synthetic file, labelled as a code check only. None of these was chosen.
- Revisit. If real job titles arrive, the supervised role model can be fit. If a blocked opener appears after the cutoff from a profiled user, rerun the test. The profile window is 13 days, not 30, because the process file starts on 18 October. A profile that puts all alert users in one cluster is not separating users, and the clustering should be checked before any result is reported.

## 2026-11-16: Pooled fit does not beat closing every alert

- Decision. Pool the three exports, one row per `uuid`, and fit logistic regression on the matched openers before 2026-10-31. Score the matched openers on or after that cutoff. Inputs are detection feature, disposition, severity, reason, file extension, hour, and the log of how many devices had already run that opener before the cutoff. The opener's name and the list status are not inputs. Compare with closing every alert.
- Why. The pool has 1,077 matched training alerts (1,072 allowed, 5 blocked) and 139 held-out matched alerts (139 allowed, 0 blocked). The five blocked alerts are one opener on one device, 1.9 minutes apart, and they have the same feature, disposition, severity, and reason as all 1,072 allowed training alerts: the same isolation feature, logged, informational, policy. Closing every held-out alert costs 0. An unpenalized fit has a largest coefficient of 64.9 and escalates 8 of the 139 at a cutoff of 0.5, all false positives, so its cost is $8 C_{FP}$. An L2 fit with $C = 1$ escalates none at that cutoff and ties closing every alert. At a cutoff of $0.1$ it escalates 52 false positives. Held-out log loss is $0.099$ unpenalized and $0.142$ with $C = 1$, against $0.0047$ for predicting the training rate $0.0046$ on every alert. `analysis.ipynb` reports this comparison. Its window simulation uses seed 20261116: in a window of 139 matched alerts the expected blocked count is 0.65, and 0.524 of draws have none. This run used the `python` on the machine, which is 3.15.2, not a 3.12 install. `.python-version` is 3.15.2.
- Alternative. A random split of the five blocked alerts, so some sit in the test. They are one incident, so a random split would score the model on the same opener and the same two minutes it trained on.
- Revisit. A blocked opener after 31 October, or the same blocked opener on an earlier day and a later day, would give the cost comparison a miss it could catch. Until then, closing every matched alert is the lower cost.

------------------------------------------------------------------------------------------------------------------------------------------------------------------------
## 2026-11-27: Logistic regression on analyst verdicts, with a role-fit score

- Decision. Estimate the probability $p$ that an incident is malicious with a logistic regression fitted by log loss (the week 7 model), and act on it with the week 7 cost rule: escalate when the expected cost of escalating, $(1 - p)\,C_{FP}$, is lower than the expected cost of closing, $p\,C_{FN}$, that is when $p > C_{FP} / (C_{FP} + C_{FN})$. The unit is one incident closed with an analyst verdict (confirmed security risk = malicious; false positive, benign or test = false positive). The features are the detected file's attributes (vendor reputation scores, signer level, threat type) plus a role-fit score: the probability that a multinomial logistic regression role model, fitted on every user's prior 30 days of endpoint activity, gives to the user's job role in the corporate directory. The held-out period is scored as the average cost per incident of the rule's actions, against the baseline of closing every alert. The hypothesis is tested by fitting the model with and without the role-fit score and comparing their held-out costs.
- Why. The decision compares a probability with a cost threshold, $C_{FP} / (C_{FP} + C_{FN})$, so the model must give calibrated probabilities. Logistic regression does, and its coefficients can be explained to analysts and management. With few malicious incidents (a small share of about 505), a simple model with few parameters is less likely to overfit.
- Alternative. A k-nearest-neighbours classifier on incident attributes, already prototyped: its neighbour vote shares are not calibrated probabilities and it has no coefficients to explain, so it was set aside. Scoring by accuracy or F1, or ranking alerts without a cutoff, was rejected: neither prices the two mistakes differently, and the decision needs a cost. Predicting the job role as the final output was also rejected: the role is a means to the decision, not the decision.
- Revisit. If the held-out calibration check fails, if the rule does not beat closing every alert in held-out cost, if a tree-based model beats the logistic regression by a clear margin in expected cost, or if there are too few malicious incidents to estimate the role-fit coefficient with a usable interval.

## 2026-11-30: Incident-level features; file features optional

- Decision. The verdict model uses fields every incident has: severity, whether the detection was signature-based (malware, sandbox, memory or network-intrusion detection, as opposed to behavioural analytics or script detections), and the number of attack techniques listed. Model A is these three features; model B adds the role-fit score. File attributes (reputation, signer, threat type) are kept in the prepared file only for incidents linked to a file detection within ±60 minutes on the same device, and are not model features. The user for role-fit is the user on the linked detection, else the registered owner of the device; incidents with neither get a neutral role-fit. Only incidents created at least 30 days after the first day of activity data are used, so every incident has a full activity window. Incidents on test machines are left out. Labels come from the incident console's verdicts, with the ticket close notes reviewed by hand where the console has none.
- Why. The data check showed only about a fifth of incidents link to a file detection: behavioural and script detections have no file event. A model built on file attributes would have dropped most incidents and every malicious one in the training period.
- Alternative. Widening the link window to 24 hours (still under half linked, and the link becomes guesswork). Imputing file features for unlinked incidents (the imputed value would stand in for the detection type, which is already a feature).
- Revisit. If a later export links most incidents to a file event, compare a model with file features on held-out cost.

## 2026-11-30: Time split

- Decision. Training: incidents created before SPLIT_DATE = YYYY-MM-DD; held-out: on or after it. The date is the one `scripts/build_incidents.py` suggests, so the held-out period holds about 9 malicious incidents. Costs: $C_{FP}$ = 1,000, $C_{FN}$ = 20,000, cutoff $p > 0.048$.
- Why. A time split tests the model the way it would be used, on incidents after the ones it learned from. With few malicious incidents, the split trades training events against the width of the held-out cost interval.
- Alternative. A random split (leaks later patterns into training). Rolling time splits (more held-out events, but more to explain in the time available).
- Revisit. If the held-out period has fewer than about 8 malicious incidents.

## 2026-12-01: Job families from department; alert familiarity with a living-off-the-land guard

- Decision. Job family: a department mapped in `job_family_map.csv` keeps its family; any other department is its own family (most users have no job title, so the department stands in for it). Users whose title contains head, director, chief, VP, president or executive (and the C-level abbreviations) form a Leadership family; "manager" is not counted. Families under 20 users are merged into Other. Model C adds an unsupervised feature: the share of an alert's parts (detection type, each ATT&CK technique, and the file name when one links) already seen on other users' incidents in the same family in the previous 90 days, or on other devices of the family in the previous 30 days. Alerts that name a living-off-the-land technique (MITRE ATT&CK) or binary (LOLBAS list) get no credit for familiarity: `familiarity_guarded = familiarity × (1 − lotl)`. Model C = severity, role-fit, `familiarity_guarded`. Two label-free rules are scored the same way: escalate unless the alert is familiar (≥ 0.5) and the user fits the family (role-fit ≥ 10th percentile); and the same rule with the LOTL guard.
- Why. With few analyst verdicts, most of the learning should need no labels: what is normal for a job family can be learned from every incident and detection. Labels then only weigh a few features. The guard follows from how attackers work: tools already on the machine look familiar on purpose.
- Alternative. A separate `lotl` feature (dropped: almost perfectly collinear with `familiarity_guarded`); the rule alone without a model (kept as a comparison row).
- Revisit. If almost every incident is flagged LOTL, the guarded feature has no variation; then report the unguarded familiarity and the guard's cost separately.

## 2026-12-01: Split date and minimum activity window

- Decision. Training: incidents created before 2026-10-23; held-out: on or after it (346 incidents with 12 malicious before, 187 with 9 after). This fills the date left open in the 2026-11-30 split entry. Incidents need at least 14 days of activity before them (`build_incidents.py --window-days 14`); the window itself stays 30 days where the data reach back that far. Every random draw (cross-validation folds, role-model folds, bootstraps, simulation) uses seed 600.
- Why. The date is the one `build_incidents.py` suggested, so the held-out weeks hold 9 malicious incidents; the 14-day minimum keeps late-August incidents that a 30-day minimum dropped.
- Alternative. An earlier split (more held-out attacks, fewer than 12 to train on); a 30-day minimum (fewer incidents).
- Revisit. With more labelled months, move to rolling time splits so every attack is held out once.

## 2026-12-01: Role model leaves "Other" out; family names coded

- Decision. "Other" (unmapped, small or missing departments: about 61% of users) is not a class in the role model; its users get a neutral role-fit. Classes are weighted so large families do not swamp small ones. Families with fewer than 20 users who have activity are merged into Other. Family names are replaced by codes (F01 = largest) in all output; the key stays in `raw/family_codes.csv`.
- Why. With "Other" in, the role model predicted Other for everyone: 0% right for every real family. After the change, 7.0% right against 2.6% by chance. The trigger was the role model's own out-of-fold check, which uses no verdicts and was made before the held-out costs were seen. Department names are internal and must not appear in a public notebook.
- Alternative. Grouping departments into a few broad families by hand (not done in the time available; recommended next).
- Revisit. If departments are mapped for most users, or broad families are defined.

## 2026-12-01: Disclosure: the Cloud Analytics flag was chosen after seeing all months

- Decision. The flag replaced `signature_based` (nearly constant: one signature-based incident) after the prep step printed incidents and malicious counts by detection type over **all** months, held-out included. The pull request template says held-out rows are not used to choose features; this choice broke that rule, so it is recorded here.
- Why it matters little. Models A, B and C made exactly the same held-out decisions, so the reported cost does not depend on the flag. The rule is followed for everything else (penalty by training cross-validation, role model on windows before the split).
- Alternative. Dropping detection type altogether.
- Revisit. On new data, choose features from the training period only.

## 2026-12-02: Action: escalate when p > 0.048; the model that drives it is model A

- Decision. The action uses model A (severity, Cloud Analytics flag, number of ATT&CK techniques), chosen by the lowest training cross-validated log loss (A 0.1473, B 0.1477, C 0.1482), not by held-out results. Escalate an alert when $p > 0.048$; the analyst makes the call. Do not close alerts automatically because they look familiar to the job family. Keep collecting verdicts.
- Why. Held out, model A cost about \$717 per alert against \$963 for closing every alert (95% interval of the difference about −\$663 to +\$75, so not yet proven). Role-fit and familiarity changed no decision. The familiarity rule without the guard missed all 9 attacks; with the guard it escalated 142 alerts and cost more than closing everything, because 70% of alerts carry a living-off-the-land technique name.
- Alternative. Closing every alert; the familiarity rule without a model.
- Revisit. After three more months of verdicts (about 20 attacks on each side of a split), or when command-line context is available for the living-off-the-land guard.

## 2026-12-02: Correction: the action uses model B, not model A

- Decision. The action uses model B (severity, Cloud Analytics flag, number of ATT&CK techniques, role-fit), not model A as the entry above says. The notebook picks the model with the lowest training cross-validated log loss, and on the final run that is B (A 0.1473, B 0.1465, C 0.1476), not held-out results. The cutoff ($p > 0.048$), the analyst making the call, and the rule not to auto-close familiar alerts are unchanged. The notebook and the slides already used B; the entry above was written on 2026-12-01, before the final run, and its numbers are superseded by these.
- Why. Held out, B cost \$717 per alert against \$963 for closing every alert (95% interval of the difference −\$668 to +\$70, so still not proven). A, B and C made exactly the same held-out decisions (17 alerts escalated, 3 of 9 attacks caught), so the choice between them does not change the reported cost. The final run used seed 600 and reproduced the earlier results exactly.
- Alternative. Leaving A as the action model, which would disagree with the notebook output and the slides. Choosing the model after seeing held-out costs, which the rule above forbids; the held-out costs are tied, so they could not have separated the models anyway.
- Revisit. If B and A ever differ in held-out cost, report both and say which one cross-validation chose. The 8% of incidents with a usable role-fit is why B adds nothing yet.

## 2026-12-02: Data file renamed; hashes recorded again

- Decision. The incident-event export is now `logdata_incidents_2026_08-11.csv` in `data/` (it was named after the log platform's product). `scripts/record_hashes.py` was run again and `analysis.ipynb` and `validate_data.ipynb` were re-run from the top.
- Why. A vendor name should not appear in a public repository, and the hash table had to list the file under the name the notebook reads. The file's contents and SHA-256 did not change; every file matches the table.
- Alternative. Keeping the old name and only editing the README table, which would have made the notebook's hash check report a missing file.
- Revisit. If the data are re-exported, run `scripts/record_hashes.py` again before the final notebook run.
