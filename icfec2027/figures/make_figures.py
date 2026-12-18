"""Regenerate the paper's figures from the analysis results.

Usage (from the repository root, after running the two analysis scripts):
    python3 icfec2027/figures/make_figures.py

Writes, for each figure:
  figures/out/<name>.pdf        a matplotlib rendering of the figure,
  figures/data/<name>.csv       the plotted values,
  figures/pgfplots/<name>.tex   the \\addplot coordinates used in the paper's LaTeX source.
"""
import csv, datetime, json
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent.parent
repo = HERE.parent
R = json.load(open(HERE / "results/results.json"))
TR = json.load(open(HERE / "results/tracker_results.json"))
EP = json.load(open(HERE / "data/epss_timeseries.json"))
KEV = {v["cveID"] for v in json.load(open(HERE / "data/kev.json"))["vulnerabilities"]}
prof = json.load(open(repo / "aggregated_summary/environmental_cve_profiles.json"))
info = {x["cve"]: x for rows in prof.values() for x in rows}

OUT = {k: HERE / "figures" / k for k in ("out", "data", "pgfplots")}
for p in OUT.values():
    p.mkdir(parents=True, exist_ok=True)

BLUE, ORANGE, AQUA, YELLOW, GREEN, GREY = "#257de0", "#f47230", "#00b894", "#f2a600", "#008a17", "#b3b3b3"
plt.rcParams.update({"font.family": "serif", "font.size": 8, "axes.spines.top": False,
                     "axes.spines.right": False, "axes.edgecolor": "#666666", "pdf.fonttype": 42})

def write_csv(name, header, rows):
    with open(OUT["data"] / f"{name}.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(header); w.writerows(rows)

def write_pgf(name, lines):
    (OUT["pgfplots"] / f"{name}.tex").write_text("\n".join(lines) + "\n")

# ---------------------------------------------------------------- Fig. footprint
fams = {"Full": (BLUE, "o"), "Slim": (ORANGE, "s"), "Alpine": (AQUA, "^")}
rows, pgf = [], []
fig, ax = plt.subplots(figsize=(3.5, 2.4))
for fam, (col, mk) in fams.items():
    pts = sorted((v["size_arm64"] / 1e6, v["unique"], img) for img, v in R["images"].items() if v["family"] == fam)
    rows += [(img, fam, f"{x:.1f}", u) for x, u, img in pts]
    pgf.append(f"% {fam}\n\\addplot coordinates {{" + " ".join(f"({x:.1f},{u + 1})" for x, u, _ in pts) + "};")
    ax.scatter([x for x, _, _ in pts], [u + 1 for _, u, _ in pts], s=18, marker=mk, color=col,
               edgecolor="white", linewidth=0.6, label={"Full": "Full Debian", "Slim": "Debian slim"}.get(fam, fam), zorder=3)
ax.set_xscale("log"); ax.set_yscale("log")
ax.set_xticks([15, 20, 50, 100, 200, 400]); ax.set_xticklabels(["15", "20", "50", "100", "200", "400"])
ax.set_yticks([1, 2, 11, 101, 1001]); ax.set_yticklabels(["0", "1", "10", "100", "1000"])
ax.minorticks_off(); ax.grid(alpha=0.2)
ax.set_xlabel("Compressed image size, linux/arm64 (MB)"); ax.set_ylabel("Unique CVEs (+1)")
ax.legend(frameon=False, loc="upper left")
fig.tight_layout(); fig.savefig(OUT["out"] / "footprint.pdf"); plt.close(fig)
write_csv("footprint", ["image", "family", "size_arm64_MB", "unique_cves"], rows)
write_pgf("footprint", pgf)

# ---------------------------------------------------------------- Fig. kernel
order = [("3.12-slim-bullseye", "Slim bullseye"), ("3.12-slim-bookworm", "Slim bookworm"),
         ("3.12-bullseye", "Full bullseye"), ("3.12-bookworm", "Full bookworm")]
ks = [(lab, TR["kernel_split"][img]["kernel"], TR["kernel_split"][img]["unique"] - TR["kernel_split"][img]["kernel"])
      for img, lab in order]
write_csv("kernel", ["image", "kernel_cves", "other_cves"], ks)
write_pgf("kernel", ["% kernel", "\\addplot coordinates {" + " ".join(f"({k},{lab})" for lab, k, _ in ks) + "};",
                     "% other", "\\addplot coordinates {" + " ".join(f"({o},{lab})" for lab, _, o in ks) + "};"])
fig, ax = plt.subplots(figsize=(3.5, 1.6))
y = range(len(ks))
ax.barh(y, [k for _, k, _ in ks], color=BLUE, edgecolor="white", label="Kernel (linux*)")
ax.barh(y, [o for _, _, o in ks], left=[k for _, k, _ in ks], color=ORANGE, edgecolor="white", label="Other source packages")
ax.set_yticks(list(y)); ax.set_yticklabels([lab for lab, _, _ in ks])
ax.set_xlabel("Unique CVEs (Python 3.12 images)")
ax.legend(frameon=False, fontsize=7, ncol=2, loc="lower center", bbox_to_anchor=(0.4, 1.0))
fig.tight_layout(); fig.savefig(OUT["out"] / "kernel.pdf"); plt.close(fig)

# ---------------------------------------------------------------- Fig. age
B = ["<=2015", "2016-19", "2020-22", "2023", "2024", "2025"]
series = [("3.12-bookworm", "Full bookworm", BLUE, 1.0), ("3.12-bullseye", "Full bullseye", BLUE, 0.45),
          ("3.12-slim-bookworm", "Slim bookworm", ORANGE, 1.0), ("3.12-slim-bullseye", "Slim bullseye", ORANGE, 0.45)]
write_csv("age", ["image"] + B, [[lab] + [TR["age_share_312"][img][b] for b in B] for img, lab, _, _ in series])
write_pgf("age", [f"% {lab}\n\\addplot coordinates {{" + " ".join(f"({'abcdef'[i]},{TR['age_share_312'][img][b]})"
                                                                for i, b in enumerate(B)) + "};" for img, lab, _, _ in series])
fig, ax = plt.subplots(figsize=(3.5, 2.2)); w = 0.2
for j, (img, lab, col, a) in enumerate(series):
    ax.bar([i + (j - 1.5) * w for i in range(len(B))], [TR["age_share_312"][img][b] for b in B], w,
           color=col, alpha=a, edgecolor="white", label=lab)
ax.set_xticks(range(len(B))); ax.set_xticklabels(["≤2015", "2016–19", "2020–22", "2023", "2024", "2025"])
ax.set_ylabel("Share of image's CVEs (%)"); ax.legend(frameon=False, ncol=2, fontsize=7, loc="upper left")
fig.tight_layout(); fig.savefig(OUT["out"] / "age.pdf"); plt.close(fig)

# ---------------------------------------------------------------- Fig. status
cats = [("fixed", "Fixed since scan", AQUA), ("unimportant", "Open: unimportant", YELLOW),
        ("no DSA", "Open: no DSA", ORANGE), ("other", "Open: other", BLUE), ("no entry", "No bookworm entry", GREY)]
bars = [("Slim bookworm", "3.12-slim-bookworm", "other"), ("Full bookworm: other", "3.12-bookworm", "other"),
        ("Full bookworm: kernel", "3.12-bookworm", "kernel")]
val = {(lab, c): TR["status_312"][img].get(f"{grp}|{c}", 0) for lab, img, grp in bars for c, _, _ in cats}
write_csv("status", ["bar"] + [c for c, _, _ in cats], [[lab] + [val[lab, c] for c, _, _ in cats] for lab, _, _ in bars])
write_pgf("status", [f"% {name}\n\\addplot coordinates {{" + " ".join(f"({val[lab, c]},{lab})" for lab, _, _ in bars) + "};"
                     for c, name, _ in cats])
fig, ax = plt.subplots(figsize=(4.0, 2.2)); left = [0] * len(bars)
fig.subplots_adjust(left=0.36, right=0.97, top=0.96, bottom=0.42)
for c, name, col in cats:
    v = [val[lab, c] for lab, _, _ in bars]
    ax.barh(range(len(bars)), v, left=left, color=col, edgecolor="white", label=name)
    left = [l + x for l, x in zip(left, v)]
ax.set_yticks(range(len(bars))); ax.set_yticklabels([lab for lab, _, _ in bars])
ax.set_xlabel("Unique CVEs (Python 3.12 images)")
fig.legend(frameon=False, fontsize=6, ncol=3, loc="lower center", bbox_to_anchor=(0.5, 0.0))
fig.savefig(OUT["out"] / "status.pdf"); plt.close(fig)

# ---------------------------------------------------------------- Fig. EPSS over time
dates = sorted(EP); t0 = datetime.date.fromisoformat(dates[0])
days = [(datetime.date.fromisoformat(d) - t0).days for d in dates]
high = sorted((c for c in EP[dates[0]] if EP[dates[0]][c] >= 0.1), key=lambda c: -EP[dates[0]][c])
kev_in_data = sorted(c for c in info if c in KEV)
highlight = {"CVE-2025-22037": (BLUE, "-"), "CVE-2011-3389": (ORANGE, "--")}
for c in kev_in_data:
    highlight[c] = (GREEN, ":")
rows, pgf = [], []
fig, ax = plt.subplots(figsize=(3.5, 2.4))
for c in high + [c for c in kev_in_data if c not in high]:
    ys = [EP[d].get(c, float("nan")) for d in dates]
    rows.append([c] + ys)
    pgf.append(f"% {c}\n\\addplot coordinates {{" + " ".join(f"({x},{y:.3f})" for x, y in zip(days, ys)) + "};")
    col, ls = highlight.get(c, (GREY, "-"))
    ax.plot(days, ys, color=col, ls=ls, lw=1.6 if c in highlight else 0.7,
            label=c if c in highlight else None, zorder=3 if c in highlight else 2)
ax.axhline(0.1, color="#666666", ls="--", lw=0.6)
ax.set_yscale("log"); ax.set_ylim(0.002, 1); ax.set_ylabel("EPSS")
ax.set_xticks([0, 40, 80, days[-1]]); ax.set_xticklabels(["23 Jul", "1 Sep", "11 Oct", "13 Dec"])
ax.legend(frameon=False, fontsize=6.5, loc="lower right")
fig.tight_layout(); fig.savefig(OUT["out"] / "epss.pdf"); plt.close(fig)
write_csv("epss", ["cve"] + dates, rows)
write_pgf("epss", pgf)

print("figures written to", HERE / "figures")
