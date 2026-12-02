"""Synthetic data shaped like the real exports, for practising the analysis.

Writes into data/ (or --out):
  user_activity_synthetic.csv   one row per user per active day (same columns as log platform search 8.1)
  directory_roles.csv           user_id, department, job_title, role_changed
  job_family_map.csv            department -> job_family
  incidents_labeled.csv         one row per closed incident: user_id, created, label, file features

Planted signals (so you can check the notebook recovers them):
  * each job family has its own activity mix; 8% of users behave like a different family (stale directory)
  * on malicious incidents, the account's activity shifts towards admin / script / remote tools and
    off-hours in the 12 days before the incident (poor role fit); --attack-strength sets how much
  * malicious files are rarer, less reputable and more often unsigned; false positives lean to
    heuristic / PUA detections - with deliberate overlap so nothing is perfectly separable

Usage:  python scripts/make_synthetic_data.py --seed 600 --out data
"""
import argparse
import hashlib
from pathlib import Path

import numpy as np
import pandas as pd

CATS = ["dev", "admin", "script", "remote", "office", "browser", "business", "other"]

FAMILIES = {   # n_users, departments, mean category mix (same order as CATS), daily launches, offhours share, unused
    "Finance":     (250, ["Accounting", "Treasury", "Payroll"], [.01, .00, .02, .00, .40, .25, .22, .10], 120, .05, .02),
    "HR":          (120, ["Human Resources", "Recruiting"],     [.00, .00, .02, .00, .48, .32, .08, .10], 100, .04, .05),
    "Sales":       (300, ["Sales", "Marketing"],                [.00, .00, .02, .01, .38, .45, .04, .10], 110, .08, .08),
    "Engineering": (350, ["Software", "Data"],                  [.35, .02, .15, .04, .12, .20, .00, .12], 260, .15, .10),
    "IT Ops":      (150, ["Infrastructure", "Service Desk"],    [.04, .22, .22, .12, .10, .18, .00, .12], 220, .18, .15),
    "Operations":  (330, ["Logistics", "Customer Support"],     [.00, .00, .02, .00, .30, .40, .15, .13],  90, .10, .03),
}


def main(seed=600, out="data", start="2026-05-01", end="2026-11-26", n_incidents=520, mal_rate=0.09, salt="synthetic",
         attack_strength=0.4):
    rng = np.random.default_rng(seed)
    out = Path(out); out.mkdir(parents=True, exist_ok=True)
    days = pd.date_range(start, end, freq="D")

    # ---- users and directory -------------------------------------------------------------
    users = []
    for fam, (n, depts, mix, vol, off, usb) in FAMILIES.items():
        for _ in range(n):
            users.append({"family": fam, "department": rng.choice(depts)})
    U = pd.DataFrame(users)
    U["user_id"] = [hashlib.sha256(f"user{i}{salt}".encode()).hexdigest() for i in range(len(U))]
    fams = list(FAMILIES)
    stale = rng.random(len(U)) < 0.08                    # directory says one thing, behaviour says another
    U["behaves_as"] = U["family"]
    U.loc[stale, "behaves_as"] = [rng.choice([f for f in fams if f != f0]) for f0 in U.loc[stale, "family"]]
    # stale users changed jobs but the directory was not updated, so their recorded change date is old too
    U["role_changed"] = (pd.Timestamp(start) - pd.to_timedelta(rng.integers(60, 2000, len(U)), "D")).strftime("%Y-%m-%d")
    U["job_title"] = U["department"] + " " + rng.choice(["Analyst", "Specialist", "Lead", "Associate"], len(U))

    # per-user activity profile: Dirichlet around the family mix, lognormal volume
    prof = {}
    for i, r in U.iterrows():
        _, _, mix, vol, off, usb = FAMILIES[r["behaves_as"]]
        p = rng.dirichlet(np.array(mix) * 60 + 0.05)
        prof[i] = (p, vol * rng.lognormal(0, 0.35), min(off * rng.lognormal(0, 0.4), 0.9), usb * rng.lognormal(0, 0.5))

    # ---- incidents (decide first, so malicious accounts can get an activity shift) ---------------
    inc_days = pd.date_range(pd.Timestamp(start) + pd.Timedelta(days=45), end, freq="D")
    created = pd.to_datetime(rng.choice(inc_days.values, n_incidents)) + pd.to_timedelta(rng.integers(0, 86400, n_incidents), "s")
    label = (rng.random(n_incidents) < mal_rate).astype(int)
    # false positives come more often from technical users (their tools trip heuristics)
    w_fp = U["behaves_as"].map({"Engineering": 3.0, "IT Ops": 3.0}).fillna(1.0).values
    inc_user = np.where(label == 1, rng.integers(0, len(U), n_incidents),
                        rng.choice(len(U), n_incidents, p=w_fp / w_fp.sum()))
    shifts = {}                                           # user index -> list of (start, end) attack windows
    for k in np.where(label == 1)[0]:
        c = created[k].normalize()
        shifts.setdefault(inc_user[k], []).append((c - pd.Timedelta(days=12), c))

    # ---- daily activity ------------------------------------------------------------------------
    rows = []
    attack_mix = np.array([.00, .40, .35, .20, .00, .00, .00, .05])
    for i in range(len(U)):
        p, vol, off, usb = prof[i]
        active = rng.random(len(days)) < np.where(days.dayofweek < 5, 0.93, 0.08)
        for d in days[active]:
            n = rng.poisson(vol)
            mix = p
            in_attack = any(s <= d < e for s, e in shifts.get(i, []))
            if in_attack:                                  # extra hands-on-keyboard activity
                mix = (1 - attack_strength) * p + attack_strength * attack_mix
                n = int(n * 1.3)
            counts = rng.multinomial(n, mix / mix.sum())
            offh = rng.binomial(n, min(off + (0.25 if in_attack else 0), 0.95))
            sess = rng.poisson(6)
            rows.append([U.at[i, "user_id"], d.strftime("%Y-%m-%d"), n, *counts[:7], counts[7],
                         int(min(n, 15 + rng.poisson(n ** 0.5 * 2))), n + sess, offh + rng.binomial(sess, off),
                         sess, 1 + (rng.random() < 0.1)])
    cols = (["user_id", "day", "proc_total"] + [f"proc_{c}" for c in CATS[:7]] + ["proc_other", "distinct_procs",
            "total_events", "offhours_events", "session_events", "devices"])
    A = pd.DataFrame(rows, columns=cols)
    A.to_csv(out / "user_activity_synthetic.csv", index=False)

    # ---- incident file features ------------------------------------------------------------------
    m = label == 1
    prev = np.where(m, rng.choice(9, n_incidents, p=[.10, .30, .25, .12, .08, .07, .04, .02, .02]),
                       rng.choice(9, n_incidents, p=[.02, .06, .10, .10, .14, .18, .18, .12, .10]))
    score = np.where(m, rng.choice(10, n_incidents, p=[.05, .15, .20, .20, .15, .12, .06, .04, .02, .01]),
                        rng.choice(10, n_incidents, p=[.05, .01, .02, .04, .12, .20, .18, .16, .12, .10]))
    sig = np.where(m, rng.choice([10, 20, 30, 60, 70], n_incidents, p=[.55, .15, .25, .04, .01]),
                      rng.choice([10, 20, 30, 60, 70], n_incidents, p=[.25, .10, .50, .10, .05]))
    threat = np.where(m, rng.choice([1, 2, 3, 5, 6], n_incidents, p=[.40, .30, .05, .15, .10]),
                         rng.choice([1, 2, 3, 5, 6], n_incidents, p=[.15, .10, .25, .40, .10]))
    det = np.where(m, rng.geometric(0.6, n_incidents), rng.geometric(0.25, n_incidents))
    # incident-level fields (what build_incidents.py produces from the real exports)
    sev = np.where(m, rng.choice([3, 4, 5], n_incidents, p=[.25, .45, .30]), rng.choice([3, 4, 5], n_incidents, p=[.50, .40, .10]))
    dtype = np.where(m, rng.choice(["Malware", "Cloud Analytics", "PowerShell", "Advanced Analytics", "Memory"], n_incidents,
                                   p=[.35, .20, .25, .10, .10]),
                        rng.choice(["Malware", "Cloud Analytics", "PowerShell", "Advanced Analytics", "Memory"], n_incidents,
                                   p=[.20, .35, .15, .25, .05]))
    ntech = np.where(m, 1 + rng.poisson(1.6, n_incidents), 1 + rng.poisson(0.8, n_incidents))
    linked = rng.random(n_incidents) < 0.25
    # techniques and files: benign alerts repeat what the user's job family usually triggers; attacks draw from the
    # whole list, more often living-off-the-land ones (planted, so the familiarity feature has something to find)
    TECH = ["Obfuscated Files or Information", "Command and Scripting Interpreter: PowerShell", "Masquerading",
            "System Binary Proxy Execution: Rundll32", "Windows Management Instrumentation", "Scheduled Task/Job",
            "Ingress Tool Transfer", "Process Injection", "Remote Services", "OS Credential Dumping",
            "Software Discovery", "Browser Extensions", "Modify Registry", "User Execution"]
    FILES = ["setup.exe", "update.exe", "installer.msi", "tool.exe", "report.xlsm", "powershell.exe", "rundll32.exe",
             "certutil.exe", "mshta.exe", "wscript.exe", "agent.exe", "plugin.dll"]
    fam_of_inc = U["family"].values[inc_user]
    fam_usual = {f: rng.choice(len(TECH), 3, replace=False) for f in FAMILIES}
    fam_files = {f: rng.choice(len(FILES), 2, replace=False) for f in FAMILIES}
    techs, fnames = [], []
    for k in range(n_incidents):
        if not m[k] and rng.random() < 0.8:
            pool = fam_usual[fam_of_inc[k]]
            pick = rng.choice(pool, min(int(ntech[k]), len(pool)), replace=False)
            fn = FILES[rng.choice(fam_files[fam_of_inc[k]])]
        else:
            w = np.array([1, 3, 1, 3, 3, 2, 2, 1, 2, 2, 1, 1, 1, 1], float) if m[k] else np.ones(len(TECH))
            pick = rng.choice(len(TECH), min(int(ntech[k]), len(TECH)), replace=False, p=w / w.sum())
            fn = FILES[rng.integers(len(FILES))]
        techs.append(", ".join(TECH[j] for j in pick))
        fnames.append(fn if linked[k] else np.nan)
    I = pd.DataFrame({
        "incident_id": [f"INC{100000 + k}" for k in range(n_incidents)],
        "created": created.strftime("%Y-%m-%dT%H:%M:%S"),
        "user_id": U["user_id"].values[inc_user],
        "label": label,
        "prevalence_band": prev, "score_band": score, "signature_level_id": sig,
        "threat_type_id": threat, "detections": det,
        "hash_count": 1 + rng.binomial(2, np.where(m, 0.25, 0.08)),
        "user_source": "detection",
        "severity_id": sev,
        "signature_based": pd.Series(dtype).str.lower().isin(["malware", "sandbox", "memory", "ips"]).astype(int).values,
        "n_techniques": ntech,
        "detection_type": dtype,
        "techniques": techs,
        "device_short": [f"pc-{k}" for k in inc_user],
        "file_name": fnames,
        "actor_name": np.nan,
        "file_linked": linked.astype(int),
        "unsigned": np.where(linked, (sig <= 10).astype(float), np.nan),
        "heuristic_or_pua": np.where(linked, np.isin(threat, [3, 5]).astype(float), np.nan),
    }).sort_values("created").reset_index(drop=True)
    I.to_csv(out / "incidents_labeled.csv", index=False)
    I[["incident_id", "created", "user_id", "device_short", "detection_type", "techniques", "file_name",
       "actor_name"]].to_csv(out / "incident_history.csv", index=False)

    U[["user_id", "department", "job_title", "role_changed"]].to_csv(out / "directory_roles.csv", index=False)
    fam_map = pd.DataFrame([(d, f) for f, (_, depts, *_r) in FAMILIES.items() for d in depts],
                           columns=["department", "job_family"])
    fam_map.to_csv(out / "job_family_map.csv", index=False)

    print(f"users {len(U)} (stale {stale.sum()}), activity rows {len(A)}, incidents {len(I)} "
          f"(malicious {I['label'].sum()}), {days[0].date()} -> {days[-1].date()}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=600)
    ap.add_argument("--out", default="data")
    ap.add_argument("--attack-strength", type=float, default=0.4,
                    help="0 = attacks leave no trace in activity, 1 = activity becomes pure admin/script/remote")
    a = ap.parse_args()
    main(seed=a.seed, out=a.out, attack_strength=a.attack_strength)
