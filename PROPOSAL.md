# Proposal

## Hypothesis

An endpoint security alert on a user whose recent endpoint activity does not fit their job role in the corporate directory is more likely to be malicious than a false positive. The quantity is the probability (0 to 1) that an endpoint security incident is malicious, one probability per incident, estimated from the affected user's endpoint activity in the 30 days before the incident was created. The probability is fitted by logistic regression, $p = 1/(1 + e^{-(\beta_0 + \beta^\top x)})$, with log loss $-\frac{1}{n}\sum_i \left[y_i \log p_i + (1 - y_i)\log(1 - p_i)\right]$, where $x$ holds an incident's features and $y_i = 1$ if incident $i$ was malicious. The test: on a later, held-out period, the cutoff rule below has a lower expected cost than closing every alert, and the model with the role-fit score has a lower expected cost than the same model without it.

## Data

The source is my organization's antivirus/EDR incidents and endpoint events, gathered by the central log collection platform and joined to job roles (department and job family) from the corporate directory. The unit of observation is one incident that an analyst closed with a verdict. The label is that verdict: incidents confirmed as a security risk are malicious; those closed as false positive, benign or test are false positives; incidents closed without a clear verdict (insufficient data, or handled outside the security team) are left out. Each incident carries the user's prior 30 days of endpoint events (processes, file detections, logons) and the incident's own fields: severity, detection type (signature-based or behavioural) and the attack techniques it lists. Only about a fifth of incidents link to a detected file, so file attributes are not model features. The sample is about 505 incidents in the 90 days to 26 November 2026, mostly false positives; a backfill extends it to the full retention period of the log platform. The role model behind the role-fit score is fitted on all users, not only those with incidents.

Two gaps separate what is measured from what the decision needs. Directory roles lag reality when people change jobs, so the role label is noisy: a mismatch can mean a stale record rather than an attacker. The mismatch rate among users with no incident measures that noise. The label is an analyst's verdict, not ground truth: verdicts can be wrong, and leaving out incidents without a clear verdict may bias the sample toward easier cases.

The data cannot leave the organization or be republished, and their use is subject to the organization's privacy review (GDPR); users are pseudonymized. There is no `data` release; `data/README.md` describes the export and holds no data.

## Decision affected by the model

For each incident, a SOC analyst decides whether to close it as a false positive or escalate it as a possible malicious actor (isolate the endpoint and investigate). The model gives each incident a probability $p$ that it is malicious and a recommended action. With $C_{FN}$ the cost of closing a real attack and $C_{FP}$ the cost of escalating a false positive (analyst hours plus the employee's lost working time), the expected cost of closing is $p \, C_{FN}$ and the expected cost of escalating is $(1 - p) \, C_{FP}$. The rule is to escalate when escalating costs less:

$$
\text{escalate if } (1 - p)\,C_{FP} < p\,C_{FN} \iff p > \frac{C_{FP}}{C_{FP} + C_{FN}}.
$$

Closing a real attack as a false positive is the costlier mistake, so the cutoff sits well below 0.5. The held-out period of $m$ incidents is scored as the average cost per incident of the rule's actions $a_i$ (1 = escalate), against the baseline of closing every alert:

$$
\text{cost} = \frac{1}{m}\sum_{i=1}^{m}\left[a_i (1 - y_i)\,C_{FP} + (1 - a_i)\,y_i\,C_{FN}\right], \qquad \text{cost}_{\text{close all}} = \bar{y}\,C_{FN}.
$$

An analyst makes the final call on every incident; the model is not used to judge or monitor employees, and that limit will be stated in the management communication and in the presentation.
