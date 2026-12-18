"""Per-image measurements used in the paper: unique CVEs, CVSS bands, image sizes, two-way ANOVA,
CVE-set overlap, EPSS over time, KEV membership and triage workloads.

Usage (from the repository root): python3 icfec2027/analysis/analysis.py
Reads aggregated_summary/environmental_cve_profiles.json and matrices.json from the repository
and the snapshots in icfec2027/data/; writes icfec2027/results/results.json.
"""
import json, collections, itertools, math
from pathlib import Path
import numpy as np
from scipy import stats

HERE = Path(__file__).resolve().parent.parent      # icfec2027/
repo = HERE.parent                                  # repository root
data = HERE / "data"
prof = json.load(open(repo / "aggregated_summary/environmental_cve_profiles.json"))
mat = json.load(open(repo / "matrices.json"))
sizes = json.load(open(data / "hub_sizes.json"))
epts = json.load(open(data / "epss_timeseries.json"))
kev = json.load(open(data / "kev.json"))
kev_added = {v["cveID"]: v["dateAdded"] for v in kev["vulnerabilities"]}
T0, T1 = "2026-07-23", "2026-12-13"

PY = ["3.9", "3.10", "3.11", "3.12", "3.13", "3.14-rc"]
VAR = ["alpine3.21", "alpine3.22", "slim-bookworm", "slim-bullseye", "bookworm", "bullseye"]
FAM = {"alpine3.21": "Alpine", "alpine3.22": "Alpine", "slim-bookworm": "Slim", "slim-bullseye": "Slim",
       "bookworm": "Full", "bullseye": "Full"}

def is_unscored(x):
    return x["base_score"] == 5.0 and x["impact_subscore"] == 5.0 and x["exploitability_subscore"] == 1.9

R = {}  # results
# ---------- per-image unique CVE sets ----------
S = {}; info = {}
for p in PY:
    for v in VAR:
        img = f"{p}-{v}"; rows = prof[img]
        u = {}
        for x in rows: u.setdefault(x["cve"], x)
        S[img] = set(u)
        for c, x in u.items(): info[c] = x
        sev = collections.Counter()
        for x in u.values():
            if is_unscored(x): sev["NA"] += 1
            elif x["base_score"] >= 9: sev["C"] += 1
            elif x["base_score"] >= 7: sev["H"] += 1
            elif x["base_score"] >= 4: sev["M"] += 1
            else: sev["L"] += 1
        e0 = [u[c]["epss"] for c in u]
        sz = sizes.get(img, {})
        R.setdefault("images", {})[img] = dict(
            python=p, variant=v, family=FAM[v], findings=len(rows), unique=len(u),
            trivy_sev=mat[p][v], cvss_sev=dict(sev), cvss_ge7=sev["H"] + sev["C"],
            epss_ge_01=sum(e >= 0.1 for e in e0), epss_ge_001=sum(e >= 0.01 for e in e0),
            epss_max=max(e0) if e0 else 0, kev=sum(c in kev_added for c in u),
            size_amd64=sz.get("amd64"), size_arm64=sz.get("arm64"), size_armv7=sz.get("armv7"),
            hub_last_updated=sz.get("last_updated"))
R["n_unique_all"] = len(info)
R["n_unscored_all"] = sum(is_unscored(x) for x in info.values())

# ---------- two-way ANOVA (additive, one obs per cell) ----------
def anova(resp):
    Y = np.array([[resp(f"{p}-{v}") for v in VAR] for p in PY], float)  # rows=python, cols=variant
    g = Y.mean(); a, b = Y.shape
    ss_py = b * ((Y.mean(1) - g) ** 2).sum(); ss_var = a * ((Y.mean(0) - g) ** 2).sum()
    ss_tot = ((Y - g) ** 2).sum(); ss_res = ss_tot - ss_py - ss_var
    df_py, df_var, df_res = a - 1, b - 1, (a - 1) * (b - 1)
    F_py = (ss_py / df_py) / (ss_res / df_res); F_var = (ss_var / df_var) / (ss_res / df_res)
    return dict(ss_py=ss_py, ss_var=ss_var, ss_res=ss_res, ss_tot=ss_tot,
                eta2_py=ss_py / ss_tot, eta2_var=ss_var / ss_tot, eta2_res=ss_res / ss_tot,
                F_py=F_py, p_py=float(stats.f.sf(F_py, df_py, df_res)),
                F_var=F_var, p_var=float(stats.f.sf(F_var, df_var, df_res)), df=(df_py, df_var, df_res))
R["anova_unique"] = anova(lambda i: R["images"][i]["unique"])
R["anova_log_unique"] = anova(lambda i: math.log10(1 + R["images"][i]["unique"]))
R["anova_cvss_ge7"] = anova(lambda i: R["images"][i]["cvss_ge7"])

# ---------- overlap structure ----------
def jac(A, B): return len(A & B) / len(A | B) if (A | B) else 1.0
within = {v: [jac(S[f"{p}-{v}"], S[f"{q}-{v}"]) for p, q in itertools.combinations(PY, 2)] for v in VAR}
R["jaccard_within_variant_min"] = {v: min(x) for v, x in within.items()}
fam_union = {v: set().union(*[S[f"{p}-{v}"] for p in PY]) for v in VAR}
fam_core = {v: set.intersection(*[S[f"{p}-{v}"] for p in PY]) for v in VAR}
R["variant_union"] = {v: len(fam_union[v]) for v in VAR}
R["variant_core"] = {v: len(fam_core[v]) for v in VAR}
R["slim_in_full"] = {
    "bookworm": len(fam_union["slim-bookworm"] & fam_union["bookworm"]) / len(fam_union["slim-bookworm"]),
    "bullseye": len(fam_union["slim-bullseye"] & fam_union["bullseye"]) / len(fam_union["slim-bullseye"])}
R["bookworm_bullseye_jaccard"] = jac(fam_union["bookworm"], fam_union["bullseye"])
R["alpine_debian_shared"] = sorted((fam_union["alpine3.21"] | fam_union["alpine3.22"]) &
                                   set().union(*[fam_union[v] for v in VAR[2:]]))
R["alpine_cves"] = {c: dict(cvss=info[c]["base_score"], epss=info[c]["epss"],
                            imgs=[i for i in S if c in S[i] and "alpine" in i]) for c in
                    sorted(set().union(fam_union["alpine3.21"], fam_union["alpine3.22"]))}
# python-version effect: what changes inside a variant
R["py_delta"] = {}
for v in VAR:
    for p, q in zip(PY, PY[1:]):
        A, B = S[f"{p}-{v}"], S[f"{q}-{v}"]
        R["py_delta"][f"{v}:{p}->{q}"] = dict(removed=sorted(A - B), added=sorted(B - A))

# ---------- EPSS over time (CVSS and EPSS kept as separate signals) ----------
dates = sorted(epts)
assert dates[0] == T0 and dates[-1] == T1
missing = sorted(c for c in info if c not in epts[T0])
R["epss_missing_t0"] = len(missing)
# check data matches T0 snapshot
match = sum(abs(epts[T0][c] - info[c]["epss"]) < 1e-6 for c in info if c in epts[T0])
R["epss_snapshot_match"] = (match, len(info) - len(missing))
def E(c, d): return epts[d].get(c, 0.0)
allc = sorted(info)
e0 = np.array([E(c, T0) for c in allc]); e1 = np.array([E(c, T1) for c in allc])
emax = np.array([max(E(c, d) for d in dates) for c in allc])
R["epss_global"] = dict(
    median_t0=float(np.median(e0)), median_t1=float(np.median(e1)),
    ge01_t0=int((e0 >= 0.1).sum()), ge01_t1=int((e1 >= 0.1).sum()), ge01_anytime=int((emax >= 0.1).sum()),
    ge001_t0=int((e0 >= 0.01).sum()), ge001_t1=int((e1 >= 0.01).sum()),
    up10x=int(((e1 >= 10 * np.maximum(e0, 1e-5)) & (e1 >= 0.01)).sum()),
    rose=int((e1 > e0).sum()), fell=int((e1 < e0).sum()),
    spearman_t0_t1=float(stats.spearmanr(e0, e1).correlation))
newly = [c for c, a, m in zip(allc, e0, emax) if a < 0.1 and m >= 0.1]
R["newly_elevated"] = [dict(cve=c, cvss=info[c]["base_score"], unscored=is_unscored(info[c]),
                            epss_t0=E(c, T0), epss_max=max(E(c, d) for d in dates),
                            epss_t1=E(c, T1), argmax=max(dates, key=lambda d: E(c, d)),
                            images=sum(c in S[i] for i in S),
                            fams=sorted({FAM[i.split('-', 1)[1] if not i.startswith('3.14-rc') else i[8:]] for i in S if c in S[i]}))
                       for c in newly]
dropped = [c for c, a, b in zip(allc, e0, e1) if a >= 0.1 and b < 0.1]
R["dropped_below"] = [dict(cve=c, t0=E(c, T0), t1=E(c, T1)) for c in dropped]
R["top_epss_t1"] = sorted(([c, E(c, T0), E(c, T1), info[c]["base_score"], sum(c in S[i] for i in S)] for c in allc),
                          key=lambda r: -r[2])[:12]
# per-image series of #CVEs with EPSS>=0.1
R["series_ge01"] = {img: [sum(E(c, d) >= 0.1 for c in S[img]) for d in dates] for img in S}
R["dates"] = dates

# ---------- triage rules applied at T0 (Table VII uses flagged_mean) ----------
# Outcome O: CVE reached EPSS>=0.1 at any weekly snapshot in (T0, T1], or is in KEV.
def outcome(c): return max(E(c, d) for d in dates[1:]) >= 0.1 or c in kev_added
rules = {
    "CVSS>=7": lambda c: (not is_unscored(info[c])) and info[c]["base_score"] >= 7,
    "CVSS>=9": lambda c: (not is_unscored(info[c])) and info[c]["base_score"] >= 9,
    "EPSS>=0.1": lambda c: E(c, T0) >= 0.1,
    "EPSS>=0.01": lambda c: E(c, T0) >= 0.01,
    "KEV": lambda c: c in kev_added and kev_added[c] <= T0,
    "CVSS>=7 or EPSS>=0.01": lambda c: ((not is_unscored(info[c])) and info[c]["base_score"] >= 7) or E(c, T0) >= 0.01,
}
R["triage"] = {}
groups = {"Full": [i for i in S if FAM[R['images'][i]['variant']] == "Full"],
          "Slim": [i for i in S if FAM[R['images'][i]['variant']] == "Slim"],
          "Alpine": [i for i in S if FAM[R['images'][i]['variant']] == "Alpine"]}
R["outcome_total_unique"] = sum(outcome(c) for c in allc)
for name, rule in rules.items():
    row = {}
    for g, imgs in groups.items():
        work_ = [sum(rule(c) for c in S[i]) for i in imgs]
        pos = [sum(outcome(c) for c in S[i]) for i in imgs]
        hit = [sum(outcome(c) and rule(c) for c in S[i]) for i in imgs]
        row[g] = dict(flagged_mean=float(np.mean(work_)), positives_mean=float(np.mean(pos)),
                      hits_mean=float(np.mean(hit)),
                      recall=(sum(hit) / sum(pos)) if sum(pos) else None,
                      precision=(sum(hit) / sum(work_)) if sum(work_) else None)
    # global over unique CVEs
    F = [c for c in allc if rule(c)]; P = [c for c in allc if outcome(c)]
    row["all"] = dict(flagged=len(F), positives=len(P), hits=len(set(F) & set(P)),
                      recall=len(set(F) & set(P)) / len(P) if P else None,
                      precision=len(set(F) & set(P)) / len(F) if F else None)
    R["triage"][name] = row

# ---------- KEV case ----------
R["kev_cases"] = [dict(cve=c, added=kev_added[c], cvss=info[c]["base_score"],
                       epss_series={d: E(c, d) for d in dates[::4] + [T1]},
                       images=sorted(i for i in S if c in S[i])) for c in allc if c in kev_added]

# ---------- footprint correlation ----------
xs = [R["images"][i]["size_arm64"] for i in S]; ys = [R["images"][i]["unique"] for i in S]
R["size_unique_spearman"] = float(stats.spearmanr(xs, ys).correlation)
fam_stats = {}
for g, imgs in groups.items():
    fam_stats[g] = dict(unique_med=float(np.median([R['images'][i]['unique'] for i in imgs])),
                        unique_min=min(R['images'][i]['unique'] for i in imgs),
                        unique_max=max(R['images'][i]['unique'] for i in imgs),
                        arm64_med=float(np.median([R['images'][i]['size_arm64'] for i in imgs])) / 1e6,
                        ge7_med=float(np.median([R['images'][i]['cvss_ge7'] for i in imgs])),
                        epss01_med=float(np.median([R['images'][i]['epss_ge_01'] for i in imgs])))
R["family_stats"] = fam_stats
(HERE / "results").mkdir(exist_ok=True)
json.dump(R, open(HERE / "results/results.json", "w"), indent=1, default=str)
print("done")
