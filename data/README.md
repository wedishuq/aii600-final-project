# Data

The files the notebook reads are internal to my organization. The terms do not allow republishing them, so there is **no `data` release** and nothing in this folder is committed except this README. They cannot be downloaded from a public source, so there is no download command: someone with access exports them from the organization's log platform, incident console, ticketing system and directory, prepares them with the scripts below, and places them in `data/`.

## Source and terms

- **Source:** antivirus/EDR incidents, file detections and endpoint process activity from the organization's central log collection platform; analyst verdicts from the incident console and the ticketing system; departments, job titles and device owners from the corporate directory.
- **Terms:** internal, confidential. Not republishable. Raw exports contain names and stay in `raw/`, which is in `.gitignore`. `scripts/pseudonymize.py` replaces every account with a salted SHA-256 ID (the salt is kept outside the repository and outside the log platform) and drops free-text columns before a file is copied into `data/`.
- **Access needed:** read access to the log platform's antivirus/EDR data, the incident export, the ticket export, and the directory exports.

## How the files are made

From the project root, with the raw exports in `raw/`:

```bash
python scripts/prepare_directory.py          # directory → directory_roles, device_owners, job family template
python scripts/merge_incident_labels.py      # incident export + tickets → raw/incident_labels.csv (verdicts)
python scripts/pseudonymize.py               # raw/ → data/, accounts hashed, free text dropped
python scripts/build_incidents.py --window-days 14   # → data/incidents_labeled.csv, data/incident_history.csv
python scripts/record_hashes.py              # SHA-256 table below
```

`job_family_map.csv` is filled by hand from `raw/job_family_map_template.csv` (department → family; it holds no personal data). To practise without the real data, `python scripts/make_synthetic_data.py --out data` writes synthetic files with the same names and columns.

## Files

| File                                     | Contents                                                                                                                                                                                                                                                      |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `incidents_labeled.csv`                  | One row per closed incident with a clear verdict: incident ID, created time, label (1 = malicious), pseudonymous user ID and its source (detection user or device owner), severity, detection type, ATT&CK techniques, number of techniques, linked file name |
| `incident_history.csv`                   | Every incident with a created time, labelled or not (no labels): the history for the familiarity score                                                                                                                                                        |
| `incident_device_detections_YYYY_MM.csv` | File detections on devices that had an incident, one file per month                                                                                                                                                                                           |
| `logdata_incidents_*.csv`                | Incident events (used by `validate_data.ipynb` only)                                                                                                                                                                                                          |
| `user_activity_YYYY_MM_DD-DD.csv`        | One row per pseudonymous user per day: process launches by category, sessions, off-hours events, devices                                                                                                                                                      |
| `directory_roles.csv`                    | Pseudonymous user ID, department, job title, employee type, account status                                                                                                                                                                                    |
| `device_owners.csv`                      | Device name, pseudonymous owner ID, operating system, test-machine flag                                                                                                                                                                                       |
| `job_family_map.csv`                     | Department → job family                                                                                                                                                                                                                                       |

## SHA-256

Written by `python scripts/record_hashes.py`; the notebook's Setup cell checks every file against this table.

<!-- hashes:start -->
| File | SHA-256 |
|---|---|
| `device_owners.csv` | 0d22b47f1fbb9dde2fe320a1e92103f1a82022b6cd9e67727e8362a9df3ae0e8 |
| `DevToolStatus.csv` | b0ffb0664b306b4102a3cfca89ce1a82b03da7d97fd2a23575b6b838953dfdc2 |
| `directory_roles.csv` | 4a54953bb0eef008c1d8df5654617a35b515836eedb3b0815bedfdf293729b2b |
| `incident_device_detections_2026_08.csv` | 618b25c1d399d4517028897796c8a19c118ef53b162d9bd93cce12fbf4e13c87 |
| `incident_device_detections_2026_09.csv` | 7f1559cd0710c54052aee41911c5ded8b6551e9e84966ba9bcb274b74e65fcc0 |
| `incident_device_detections_2026_10.csv` | 92f9e1815f7438bf43f3fcdd05a88936c02036e3daf722440940e4b8000ecaa4 |
| `incident_device_detections_2026_11.csv` | ec6c09fdf1ce09a9662733b3b2b45c0f399c6833f8fc5bb7f9bad8192287572a |
| `incident_history.csv` | 6dc612154584832b736ed8f618d01738348ac7bcd41c9564a3a585d7c7fb3db8 |
| `incidents_labeled.csv` | 9d749bd350491ad885b58e5d47bff9031eaf8c84471819c107c256d8e80a20b0 |
| `job_family_map.csv` | 420fc982367b4f446dca0e46b716b027cd289ddd2d45af4e7a963b8201ae35d5 |
| `logdata_incidents_2026_08-11.csv` | 3d4a7c6e6492ed09e9c2e232fa59c860b24f1e6046cecb9a69976b94d07920fb |
| `user_activity_2026_08_01-07.csv` | 2814c8b70943f0844b0d9e5f5e012a70db9d31621e9132a9ce6d3a644dfb9c49 |
| `user_activity_2026_08_08-14.csv` | 51393faa655a972dd6797a2c58055dd011e382684d269e43c498a8be8629ca81 |
| `user_activity_2026_08_15-21.csv` | cdddeac62a17a3d59a73cc506f0b2b7b36297c87c7dead53fa660289de57f2bc |
| `user_activity_2026_08_22-28.csv` | 8f58b42e7d42a33005b9b4b2883e34ed6ef5ee3ad46e4ca80dddc7c6f4b80749 |
| `user_activity_2026_08_29-09_04.csv` | 239475a4baa558b077196fd7952c7fd3b1e34c24c182a18906ef44d8a0a3d632 |
| `user_activity_2026_09_05-11.csv` | ff326ef3126ad5971c549dd409b0b5bf73825a03b4cc52e6a35937cd6a05979b |
| `user_activity_2026_09_12-18.csv` | fa40f9c91063d7edb084c66b8d0c9f720214203caced923529a655f752e2344d |
| `user_activity_2026_09_19-25.csv` | a925c7c056e2505ab2dba7586ae6fe5e6f3043f2930c25da7a7be5380880816e |
| `user_activity_2026_09_26-10_02.csv` | 131fa8d97a496aa7286affd773b41357034a58c71cd780fdd3ed2cbb3267a421 |
| `user_activity_2026_10_03-09.csv` | adb400b1c9c484f6e5ef48add85db346dbce5f1c4b1024a017066653fc723e7d |
| `user_activity_2026_10_10-16.csv` | 2ff240728c7b10f4fcd612e2c8ac9349863c2d4780bc84dca466aa14e548df3d |
| `user_activity_2026_10_17-23.csv` | 74f03df843d53f5ca97c247cc9324fb20f831cdbb32ee166600e135aab4e71b1 |
| `user_activity_2026_10_24-30.csv` | ddcee62463160dcd5a6bb98b316dfc9daade91d6b0d06ffe23606c189a05abd7 |
| `user_activity_2026_10_31-11_06.csv` | d7f4ee21eea24983488018fff58bf342977d8db299b7007b3cebe7394bf6e68e |
| `user_activity_2026_11_07-13.csv` | 656f2e1c0a683fd017821d8197d28c6017b79092eccb8c1963234cd73104de2c |
| `user_activity_2026_11_14-20.csv` | 0ecf05c927382a3ca06576ca64850fdf8f18bffd14b651252feebd1e5517eccf |
| `user_activity_2026_11_21-27.csv` | 78ebcd9c12ee47cd89ec6d8dd479de379764448d364c1fb4c423b28dc6c5bd56 |
| `user_activity_2026_11_28-30.csv` | 9afd399d03880b73292b7c9d2ca514726bbdad2ec36cb1a531b74ca42e1f1382 |
<!-- hashes:end -->

## Unit of observation, sample size, time span

- **Unit:** one antivirus/EDR incident closed by an analyst with a clear verdict (malicious or false positive).
- **Sample size:** 626 incidents exported, 593 with a clear verdict; 533 in the model table after leaving out incidents without a usable created time, on test machines, or with fewer than 14 days of activity before them (21 malicious: 12 before the split, 9 after).
- **Time span:** incidents from August to November 2026; user activity from 1 August to 29 November 2026.
