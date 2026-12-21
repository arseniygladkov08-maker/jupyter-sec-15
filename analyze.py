import json
import re
from collections import Counter
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
FIG_DIR = BASE_DIR / "figures"
CSV_PATH = DATA_DIR / "jupyter_vulns.csv"
STATS_PATH = DATA_DIR / "stats.json"

FIG_DIR.mkdir(parents=True, exist_ok=True)

CWE_TOP25_2025 = {
    "CWE-79": 1,
    "CWE-89": 2,
    "CWE-352": 3,
    "CWE-862": 4,
    "CWE-787": 5,
    "CWE-22": 6,
    "CWE-416": 7,
    "CWE-125": 8,
    "CWE-78": 9,
    "CWE-94": 10,
    "CWE-120": 11,
    "CWE-434": 12,
    "CWE-476": 13,
    "CWE-121": 14,
    "CWE-502": 15,
    "CWE-122": 16,
    "CWE-863": 17,
    "CWE-20": 18,
    "CWE-284": 19,
    "CWE-200": 20,
    "CWE-306": 21,
    "CWE-918": 22,
    "CWE-77": 23,
    "CWE-639": 24,
    "CWE-770": 25,
}


def to_bool(series: pd.Series) -> pd.Series:
    return series.astype(str).str.strip().str.lower().isin(["true", "1", "yes"])


def to_float(val):
    if pd.isna(val) or str(val).strip() == "":
        return None
    s = str(val).replace(",", ".").strip()
    m = re.search(r"\d+(?:\.\d+)?", s)
    return float(m.group(0)) if m else None


def parse_cwes(val) -> list:
    if pd.isna(val) or str(val).strip() == "":
        return []
    return re.findall(r"CWE-\d+", str(val))


def classify_cwe_group(cwes: list) -> str:
    s = set(cwes)
    if s & {"CWE-79", "CWE-80", "CWE-87", "CWE-116"}:
        return "XSS / вывод в браузер"
    if s & {"CWE-287", "CWE-288", "CWE-306", "CWE-346", "CWE-384", "CWE-522", "CWE-613", "CWE-862", "CWE-863", "CWE-639", "CWE-284"}:
        return "Аутентификация, токены и доступ"
    if s & {"CWE-77", "CWE-78", "CWE-94", "CWE-95", "CWE-502"}:
        return "Выполнение кода и инъекции"
    if s & {"CWE-22", "CWE-23", "CWE-36", "CWE-59", "CWE-73", "CWE-434"}:
        return "Обход путей и файлы"
    if s & {"CWE-352", "CWE-918", "CWE-601"}:
        return "CSRF / SSRF / редиректы"
    if s & {"CWE-200", "CWE-209", "CWE-532", "CWE-319", "CWE-312"}:
        return "Утечка данных"
    return "Прочее / не указано"


def main() -> None:
    if not CSV_PATH.exists():
        raise FileNotFoundError(f"Не найден файл {CSV_PATH}. Сначала запусти collect.py.")

    df = pd.read_csv(CSV_PATH, encoding="utf-8-sig")
    total_rows = len(df)

    in_nvd = to_bool(df["in_nvd"])
    in_ghsa = to_bool(df["in_ghsa"])
    in_osv = to_bool(df["in_osv"])
    in_bdu = to_bool(df["in_bdu"])
    in_osv_or_ghsa = in_osv | in_ghsa
    in_kev = to_bool(df["in_kev"])

    n_bases_group = in_nvd.astype(int) + in_osv_or_ghsa.astype(int) + in_bdu.astype(int)
    in_3 = int((n_bases_group == 3).sum())
    in_2 = int((n_bases_group == 2).sum())
    in_1 = int((n_bases_group == 1).sum())
    assert in_3 + in_2 + in_1 == total_rows, "Контрольная сумма по базам не сошлась!"

    combos = Counter()
    for n, g, o, b in zip(in_nvd, in_ghsa, in_osv, in_bdu):
        parts = []
        if n:
            parts.append("NVD")
        if g:
            parts.append("GHSA")
        if o:
            parts.append("OSV")
        if b:
            parts.append("БДУ")
        combos["+".join(parts) if parts else "нет"] += 1


    pub_cve = pd.to_datetime(df["published_cve"], errors="coerce")
    pub_bdu = pd.to_datetime(df["published_bdu"], errors="coerce")
    bdu_delays = (pub_bdu - pub_cve).dt.days.dropna()
    bdu_median_delay = float(bdu_delays.median()) if len(bdu_delays) > 0 else None


    fig, axes = plt.subplots(1, 2, figsize=(11, 4.2))
    base_names = ["NVD", "GHSA", "OSV", "БДУ"]
    base_counts = [int(in_nvd.sum()), int(in_ghsa.sum()), int(in_osv.sum()), int(in_bdu.sum())]
    bars = axes[0].bar(base_names, base_counts, color=["#2b6cb0", "#1f7a5c", "#3182ce", "#c53030"])
    axes[0].set_title("Записей о Jupyter в каждой базе")
    axes[0].set_ylabel("Количество записей")
    for b in bars:
        axes[0].text(b.get_x() + b.get_width() / 2, b.get_height() + 0.5, f"{int(b.get_height())}", ha="center", va="bottom")

    top_combos = combos.most_common(8)
    labels_c = [k for k, _ in top_combos][::-1]
    vals_c = [v for _, v in top_combos][::-1]
    axes[1].barh(labels_c, vals_c, color="#3182ce")
    axes[1].set_title("Сочетания баз")
    axes[1].set_xlabel("Количество записей")
    for i, v in enumerate(vals_c):
        axes[1].text(v + 0.3, i, str(v), va="center")

    plt.tight_layout()
    plt.savefig(FIG_DIR / "fig1_bases.png", dpi=150)
    plt.close()

    cwe_counter = Counter()
    group_counter = Counter()
    for val in df["cwe"]:
        cwes = parse_cwes(val)
        for c in set(cwes):
            cwe_counter[c] += 1
        group_counter[classify_cwe_group(cwes)] += 1

    top5_cwe = cwe_counter.most_common(5)
    top10_cwe = cwe_counter.most_common(10)

    fig, axes = plt.subplots(1, 2, figsize=(12, 4.6))
    cwe_labels = [
        f"{c} (Top25: {CWE_TOP25_2025[c]})" if c in CWE_TOP25_2025 else f"{c} (вне Top25)"
        for c, _ in top10_cwe
    ][::-1]
    cwe_vals = [v for _, v in top10_cwe][::-1]
    cwe_colors = ["#2b6cb0" if c in CWE_TOP25_2025 else "#a0aec0" for c, _ in top10_cwe][::-1]
    axes[0].barh(cwe_labels, cwe_vals, color=cwe_colors)
    axes[0].set_title("Топ-10 CWE (синий — в CWE Top 25 2025)")
    for i, v in enumerate(cwe_vals):
        axes[0].text(v + 0.2, i, str(v), va="center")

    grp_items = group_counter.most_common()
    grp_labels = [k for k, _ in grp_items][::-1]
    grp_vals = [v for _, v in grp_items][::-1]
    axes[1].barh(grp_labels, grp_vals, color="#dd6b20")
    axes[1].set_title("Группы ошибок по записям")
    for i, v in enumerate(grp_vals):
        axes[1].text(v + 0.2, i, str(v), va="center")

    plt.tight_layout()
    plt.savefig(FIG_DIR / "fig2_cwe.png", dpi=150)
    plt.close()


    same_version_diffs = []
    mixed_version_diffs = []
    scatter_x, scatter_y, scatter_kev = [], [], []

    for _, row in df.iterrows():
        nvd_s = to_float(row.get("cvss31_nvd"))
        cna_s = to_float(row.get("cvss31_cna"))
        cna_v = str(row.get("cvss_cna_ver", "")).strip()
        bdu_s = to_float(row.get("cvss_bdu"))
        bdu_v = str(row.get("cvss_bdu_version", "")).strip()
        epss_v = to_float(row.get("epss"))
        cid = str(row.get("cve_id", ""))

        if nvd_s is not None and cna_s is not None:
            diff = round(abs(nvd_s - cna_s), 1)
            rec = {"cve_id": cid, "pair": f"NVD 3.1 / CNA {cna_v or '?'}", "a": nvd_s, "b": cna_s, "diff": diff}
            if cna_v == "3.1":
                same_version_diffs.append(rec)
            else:
                mixed_version_diffs.append(rec)

        if nvd_s is not None and bdu_s is not None:
            diff = round(abs(nvd_s - bdu_s), 1)
            rec = {"cve_id": cid, "pair": f"NVD 3.1 / БДУ {bdu_v or '?'}", "a": nvd_s, "b": bdu_s, "diff": diff}
            if bdu_v == "3.1":
                same_version_diffs.append(rec)
            else:
                mixed_version_diffs.append(rec)

        base_cvss = nvd_s if nvd_s is not None else cna_s
        if base_cvss is not None and epss_v is not None:
            scatter_x.append(base_cvss)
            scatter_y.append(epss_v)
            scatter_kev.append(str(row.get("in_kev", "")).strip().lower() in ["true", "1", "yes"])

    big_diff_same = [r for r in same_version_diffs if r["diff"] >= 1.0]
    big_diff_mixed = [r for r in mixed_version_diffs if r["diff"] >= 1.0]

    fig, axes = plt.subplots(1, 2, figsize=(11.5, 4.4))
    nvd_scores = [to_float(x) for x in df["cvss31_nvd"]]
    nvd_scores = [x for x in nvd_scores if x is not None]
    if nvd_scores:
        axes[0].hist(nvd_scores, bins=[0, 4, 7, 9, 10.1], color="#2b6cb0", edgecolor="white")
        axes[0].set_title(f"Распределение CVSS 3.1 NVD (n={len(nvd_scores)})")
        axes[0].set_xlabel("Базовая оценка CVSS 3.1")
        axes[0].set_ylabel("Число CVE")
    else:
        axes[0].text(0.5, 0.5, "Нет оценок NVD 3.1", ha="center", va="center")


    for flag, label, color, marker in [(False, "не в KEV", "#2b6cb0", "o"), (True, "в KEV", "#c53030", "*")]:
        xs = [x for x, k in zip(scatter_x, scatter_kev) if k == flag]
        ys = [y for y, k in zip(scatter_y, scatter_kev) if k == flag]
        if xs:
            axes[1].scatter(xs, ys, label=label, color=color, marker=marker, s=90 if flag else 35, alpha=0.8)
    axes[1].set_title("CVSS и EPSS (с отметкой KEV)")
    axes[1].set_xlabel("CVSS 3.x (NVD, иначе CNA)")
    axes[1].set_ylabel("EPSS")
    axes[1].legend()

    plt.tight_layout()
    plt.savefig(FIG_DIR / "fig3_cvss_epss.png", dpi=150)
    plt.close()

    ch_counts = Counter(df["channel"].fillna("не указано").astype(str).str.strip().replace("", "не указано"))
    fig, ax = plt.subplots(figsize=(7.5, 3.8))
    ch_items = ch_counts.most_common()
    ax.barh([k for k, _ in ch_items][::-1], [v for _, v in ch_items][::-1], color="#2b6cb0")
    ax.set_title("Каналы раскрытия уязвимостей")
    ax.set_xlabel("Количество записей")
    for i, (_, v) in enumerate(ch_items[::-1]):
        ax.text(v + 0.3, i, str(v), va="center")
    plt.tight_layout()
    plt.savefig(FIG_DIR / "fig4_channels.png", dpi=150)
    plt.close()

    stats = {
        "total_rows": total_rows,
        "in_nvd": int(in_nvd.sum()),
        "in_ghsa": int(in_ghsa.sum()),
        "in_osv": int(in_osv.sum()),
        "in_bdu": int(in_bdu.sum()),
        "in_kev": int(in_kev.sum()),
        "in_3_groups": in_3,
        "in_2_groups": in_2,
        "in_1_group": in_1,
        "combos": dict(combos.most_common()),
        "bdu_delay_count": int(len(bdu_delays)),
        "bdu_delay_median_days": bdu_median_delay,
        "top5_cwe": top5_cwe,
        "cwe_groups": dict(group_counter.most_common()),
        "cvss_same_version_pairs": len(same_version_diffs),
        "cvss_same_version_diff_ge_1": big_diff_same,
        "cvss_mixed_version_pairs": len(mixed_version_diffs),
        "cvss_mixed_version_diff_ge_1": big_diff_mixed,
        "channels": dict(ch_counts.most_common()),
    }
    STATS_PATH.write_text(json.dumps(stats, ensure_ascii=False, indent=2), encoding="utf-8")

    print("=== ИТОГИ АНАЛИЗА (data/stats.json) ===")
    print(f"Всего записей: {total_rows} (проверка: {in_3} + {in_2} + {in_1} = {in_3 + in_2 + in_1})")
    print(f"NVD: {stats['in_nvd']} | GHSA: {stats['in_ghsa']} | OSV: {stats['in_osv']} | БДУ: {stats['in_bdu']} | KEV: {stats['in_kev']}")
    print(f"Задержка БДУ (n={stats['bdu_delay_count']}): медиана = {bdu_median_delay} дн.")
    print(f"Топ-5 CWE: {top5_cwe}")
    print(f"CVSS одной версии (>=1.0 балла): {len(big_diff_same)} из {len(same_version_diffs)}")
    print(f"CVSS смешанных версий (>=1.0 балла): {len(big_diff_mixed)} из {len(mixed_version_diffs)}")
    print("Графики сохранены в папку figures/")


if __name__ == "__main__":
    main()