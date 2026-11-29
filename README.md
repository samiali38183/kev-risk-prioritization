# kev-risk-prioritization

[![ci](https://github.com/samiali38183/kev-risk-prioritization/actions/workflows/ci.yml/badge.svg)](https://github.com/samiali38183/kev-risk-prioritization/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.9%2B%20%C2%B7%20stdlib%20only-blue)
![license](https://img.shields.io/badge/license-MIT-lightgrey)

If you can patch only part of your vulnerability backlog this sprint, this command-line tool gives you a ranked list to review. Give it a CSV of findings and a local copy of CISA's Known Exploited Vulnerabilities (KEV) catalog. It weighs known exploitation, how important the affected asset is, estimated exploitation likelihood (EPSS), and severity (CVSS, if supplied). Being listed in KEV gives a finding the largest boost, but doesn't guarantee it ranks first. The offline workflow needs only Python's standard library.

The [saved snapshot analysis](docs/real_data_analysis.md) shows how the ranking behaves with real KEV and EPSS data, invented assets, and no CVSS. The weights have not been tested against patching outcomes. This is a prioritization case study, not a deadline calculator or an implementation of [CISA BOD 26-04](docs/bod-26-04.md). [KEVGate](https://github.com/samiali38183/kevgate) brings the scoring approach to an API, and [KEVGate Admit](https://github.com/samiali38183/kevgate-admit) uses it for Kubernetes admission policy.

![Left: EPSS scores of 1,779 known-exploited CVEs against 5,000 others, medians 0.533 and 0.006, AUC 0.9515. Right: this tool puts all 100 KEV findings of a 2,000-row list in its top 100, EPSS alone puts 65 and asset criticality alone puts 10. Bottom: the AUC is partly circular and the weights are unvalidated.](docs/img/hero-real-data.png)

*Computed from the pinned snapshot in [`data/snapshot/`](data/snapshot/SNAPSHOT.md) (CISA KEV catalog 2026.11.10, FIRST EPSS scores for 2026-11-11) by `docs/img/make_hero.py`, which needs matplotlib; the tool itself does not. The 100 of 100 comes mostly from the weights, since KEV carries 0.40 of the score. The 0.9515 AUC is partly circular: EPSS is trained on exploitation evidence that overlaps with what KEV records, so it does not validate either. Assets (ACR, names, days open) in the real-data list are invented, and no CVSS is used with it.*

## Try it

Python 3.9 or newer, standard library only, no network.

```
git clone https://github.com/samiali38183/kev-risk-prioritization && cd kev-risk-prioritization
python kev_prioritize.py data/sample_findings.csv --kev data/sample_kev.json --top 14
python -m unittest discover -s tests        # 63 tests
```

```
  #  risk  KEV CVE              CVSS  EPSS ACR days  asset
  1  99.4  yes CVE-2021-44228   10.0 0.970   8   42  web-portal-01
  ...
 12  85.0  yes CVE-2021-34527    8.8 0.960   4  160  print-srv-03
 13  38.5  -   CVE-2023-99996    8.8 0.050   7   22  backup-srv-02
```

The demo file uses real KEV CVE IDs with invented values for everything else, so row 13, a CVSS 8.8 on a high-criticality asset, ranking below every KEV match shows what the formula does and nothing about real systems. No internal, DHS or CBP data is in the repository.

## The score

```
risk = 100 * ( 0.40*kev + 0.25*(acr/8) + 0.20*epss + 0.20*(cvss/10) ) / 1.05
```

KEV is worth as much as EPSS and CVSS together, so on the same asset a KEV finding never scores below a non-KEV one. Across different assets that does not hold. A list is scored with CVSS on every row or on none, and a mixed list is refused unless you pass `--allow-mixed`. The weights are a design choice with no outcome data behind them.

## More

[Design decisions, evidence, limitations and repository layout](docs/DESIGN_AND_LIMITS.md), [methodology](docs/methodology.md), [real-data analysis](docs/real_data_analysis.md), [how to refresh the snapshot](docs/REFRESHING_SNAPSHOT.md), [changelog](CHANGELOG.md).

## Design

- Input is a CSV with a header: `cve, asset, acr (1-8), epss (0-1), days_open`; optional `cvss (0-10), system_group, vendor, internet_exposed`. Rows are range-checked and a bad row fails the run with exit code 2.
- KEV matching is a set lookup of upper-cased CVE IDs against a CISA-schema JSON file (`--kev`, offline) or the live feed (`--kev-live`, the only network call, 30 s timeout). An empty catalog is rejected.
- The score is the weighted sum above divided by the weight total, so it is always 0-100. Without a CVSS column the CVSS weight is dropped and the rest is renormalized; such scores are marked `kev+acr+epss` and never mixed with `kev+acr+epss+cvss` ones.
- `days_open` and `internet_exposed` are validated and carried to the output but do not enter the score; `days_open` only feeds the population mean and a late sort tie-break.
- Ties are broken by KEV, EPSS, CVSS, ACR, days open, then input order, so the ranking is total and reproducible.
- Output is `--format text` (top N, population comparison, KEV concentration by system group), `csv` or `json`, to stdout or `-o FILE`.
- Weights live in a dict that `score_all()` accepts as a library argument; the CLI has no `--weights` flag.
- Standard library only, Python 3.9+, single file; tests run with `unittest` and golden files pin the demo output.

## Limitations

- Every asset value (ACR, names, days open) in the repository is invented; only the KEV catalog and EPSS scores in the snapshot are real.
- The weights are not validated against outcome data, and EPSS and KEV are not independent signals, so combining them double counts to some extent.
- No remediation deadlines or SLA evaluation: it does not implement the BOD 26-04 decision table, and `internet_exposed` never changes a score.
- No enrichment: EPSS and CVSS must already be in your CSV. Live mode fetches only the KEV catalog, never EPSS or NVD.
- With `--allow-mixed`, CVSS values that do exist are ignored for scoring so all rows share one scale.
- A CVE absent from KEV is not known to be safe; the catalog is incomplete by design.
- I have only run it on the files in this repository, not on a real scanner export.

The full list is in [docs/DESIGN_AND_LIMITS.md](docs/DESIGN_AND_LIMITS.md).

## License

MIT, see [LICENSE](LICENSE). The pinned KEV data is CC0 1.0; EPSS data is free to use with attribution requested.
