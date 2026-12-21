import argparse
import json
import os
import re
import time
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import pandas as pd
import requests

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
RAW_DIR = DATA_DIR / "raw"
BDU_DIR = DATA_DIR / "bdu"

NVD_KEYWORDS = ["jupyter", "jupyterlab", "jupyter_server"]
ALLOWED_CPE_PRODUCTS = {
    ("jupyter", "notebook"),
    ("jupyter", "jupyter_notebook"),
    ("jupyter", "jupyterlab"),
    ("jupyter", "jupyter_server"),
    ("jupyter", "server"),
    ("jupyter", "jupyter"),
}

OSV_PACKAGES = [
    ("PyPI", "notebook"),
    ("PyPI", "jupyterlab"),
    ("PyPI", "jupyter-server"),
    ("PyPI", "jupyter_server"),
]

GHSA_AFFECTS = [
    "notebook",
    "jupyterlab",
    "jupyter-server",
    "jupyter_server",
]

SESSION = requests.Session()
SESSION.headers.update({"User-Agent": "jupyter-vuln-research/1.0"})


def ensure_dirs() -> None:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    BDU_DIR.mkdir(parents=True, exist_ok=True)


def save_json(path: Path, obj: Any) -> None:
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")


def date_chunks(start_dt: date, end_dt: date, max_days: int = 119) -> List[Tuple[date, date]]:
    chunks = []
    cur = start_dt
    while cur <= end_dt:
        nxt = min(cur + timedelta(days=max_days), end_dt)
        chunks.append((cur, nxt))
        cur = nxt + timedelta(days=1)
    return chunks


def extract_cpes_from_nvd(cve_obj: Dict[str, Any]) -> List[str]:
    cpes: List[str] = []
    for cfg in cve_obj.get("configurations", []):
        for node in cfg.get("nodes", []):
            for match in node.get("cpeMatch", []):
                crit = match.get("criteria")
                if crit:
                    cpes.append(crit)
    return cpes


def is_allowed_jupyter_cpe(cpes: List[str]) -> bool:
    for cpe in cpes:
        parts = cpe.split(":")
        if len(parts) >= 5:
            vendor = parts[3].lower()
            product = parts[4].lower()
            if (vendor, product) in ALLOWED_CPE_PRODUCTS:
                return True
    return False


def fetch_nvd(start_dt: date, end_dt: date) -> Tuple[Dict[str, Dict[str, Any]], List[Dict[str, Any]]]:
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    api_key = os.getenv("NVD_API_KEY", "").strip()
    headers = {"apiKey": api_key} if api_key else {}
    sleep_sec = 0.7 if api_key else 6.5

    seen_raw: Dict[str, Dict[str, Any]] = {}
    accepted: Dict[str, Dict[str, Any]] = {}
    rejected: List[Dict[str, Any]] = []

    chunks = date_chunks(start_dt, end_dt, max_days=119)
    print(f"[NVD] Запрос по {len(NVD_KEYWORDS)} ключевым словам, {len(chunks)} интервалов...")

    for kw in NVD_KEYWORDS:
        for c_start, c_end in chunks:
            start_index = 0
            while True:
                params = {
                    "keywordSearch": kw,
                    "pubStartDate": f"{c_start.isoformat()}T00:00:00.000",
                    "pubEndDate": f"{c_end.isoformat()}T23:59:59.999",
                    "resultsPerPage": 2000,
                    "startIndex": start_index,
                }
                resp = SESSION.get(url, params=params, headers=headers, timeout=45)
                if resp.status_code == 429:
                    print("[NVD] Rate limit (429), ждём 30 секунд...")
                    time.sleep(30)
                    continue
                resp.raise_for_status()
                data = resp.json()

                vulns = data.get("vulnerabilities", [])
                for item in vulns:
                    cve = item.get("cve", {})
                    cve_id = cve.get("id")
                    if cve_id and cve_id not in seen_raw:
                        seen_raw[cve_id] = cve

                total = data.get("totalResults", 0)
                start_index += len(vulns)
                time.sleep(sleep_sec)
                if start_index >= total or not vulns:
                    break

    for cve_id, cve in sorted(seen_raw.items()):
        cpes = extract_cpes_from_nvd(cve)
        if is_allowed_jupyter_cpe(cpes):
            accepted[cve_id] = cve
        else:
            rejected.append({
                "cve_id": cve_id,
                "published": cve.get("published"),
                "cpes": cpes[:10],
                "reason": "CPE не относится к целевым продуктам Jupyter",
            })

    save_json(RAW_DIR / "nvd_accepted.json", list(accepted.values()))
    save_json(RAW_DIR / "nvd_rejected_by_cpe.json", rejected)
    print(f"[NVD] Найдено кандидатов: {len(seen_raw)} | Отобрано по CPE: {len(accepted)} | Отброшено: {len(rejected)}")
    return accepted, rejected


def fetch_osv() -> List[Dict[str, Any]]:
    url = "https://api.osv.dev/v1/query"
    by_id: Dict[str, Dict[str, Any]] = {}
    print("[OSV] Запрос уязвимостей по пакетам PyPI...")

    for ecosystem, pkg in OSV_PACKAGES:
        payload = {"package": {"name": pkg, "ecosystem": ecosystem}}
        resp = SESSION.post(url, json=payload, timeout=45)
        if resp.status_code != 200:
            print(f"[OSV] Ошибка для {ecosystem}/{pkg}: {resp.status_code}")
            continue
        for vuln in resp.json().get("vulns", []):
            vid = vuln.get("id")
            if vid:
                by_id[vid] = vuln
        time.sleep(0.3)

    vulns = list(by_id.values())
    save_json(RAW_DIR / "osv.json", vulns)
    print(f"[OSV] Найдено уникальных записей: {len(vulns)}")
    return vulns

def fetch_ghsa(cve_ids: Set[str]) -> Dict[str, Dict[str, Any]]:
    url = "https://api.github.com/advisories"
    token = os.getenv("GITHUB_TOKEN", "").strip()
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    by_ghsa: Dict[str, Dict[str, Any]] = {}
    print("[GHSA] Запрос глобальных бюллетеней по пакетам Jupyter...")

    for pkg in GHSA_AFFECTS:
        params = {"affects": pkg, "ecosystem": "pip", "per_page": 100}
        resp = SESSION.get(url, params=params, headers=headers, timeout=45)
        if resp.status_code == 200:
            for adv in resp.json():
                gid = adv.get("ghsa_id")
                if gid:
                    by_ghsa[gid] = adv
        else:
            print(f"[GHSA] Ошибка для пакета {pkg}: {resp.status_code}")
        time.sleep(0.4)

    known_cves = {a.get("cve_id") for a in by_ghsa.values() if a.get("cve_id")}
    missing_cves = sorted(c for c in cve_ids if c not in known_cves)
    print(f"[GHSA] Дозапрос по {len(missing_cves)} недостающим CVE...")
    for cve_id in missing_cves:
        resp = SESSION.get(url, params={"cve_id": cve_id}, headers=headers, timeout=45)
        if resp.status_code == 200:
            for adv in resp.json():
                gid = adv.get("ghsa_id")
                if gid:
                    by_ghsa[gid] = adv
        elif resp.status_code in (403, 429):
            print("[GHSA] Rate limit GitHub, останавливаю дозапрос по отдельным CVE.")
            break
        time.sleep(0.5 if token else 1.2)

    save_json(RAW_DIR / "ghsa.json", list(by_ghsa.values()))
    print(f"[GHSA] Найдено уникальных бюллетеней: {len(by_ghsa)}")
    return by_ghsa

def fetch_kev() -> Dict[str, str]:
    url = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
    print("[KEV] Загрузка каталога CISA KEV...")
    resp = SESSION.get(url, timeout=45)
    resp.raise_for_status()
    data = resp.json()
    save_json(RAW_DIR / "kev_meta.json", {
        "catalogVersion": data.get("catalogVersion"),
        "dateReleased": data.get("dateReleased"),
        "count": data.get("count"),
    })
    kev_map = {
        v["cveID"]: v.get("dateAdded", "")
        for v in data.get("vulnerabilities", [])
        if v.get("cveID")
    }
    print(f"[KEV] Загружено записей: {len(kev_map)} (версия {data.get('catalogVersion')})")
    return kev_map


# =========================
# 5. FIRST EPSS
# =========================
def fetch_epss(cve_ids: Set[str]) -> Dict[str, Dict[str, str]]:
    url = "https://api.first.org/data/v1/epss"
    sorted_cves = sorted(c for c in cve_ids if c.startswith("CVE-"))
    result: Dict[str, Dict[str, str]] = {}
    print(f"[EPSS] Запрос EPSS для {len(sorted_cves)} CVE...")

    for i in range(0, len(sorted_cves), 100):
        batch = sorted_cves[i : i + 100]
        resp = SESSION.get(url, params={"cve": ",".join(batch)}, timeout=45)
        if resp.status_code != 200:
            print(f"[EPSS] Ошибка батча {i}: {resp.status_code}")
            continue
        for row in resp.json().get("data", []):
            cid = row.get("cve")
            if cid:
                result[cid] = {
                    "epss": row.get("epss", ""),
                    "percentile": row.get("percentile", ""),
                    "date": row.get("date", ""),
                }
        time.sleep(0.3)

    save_json(RAW_DIR / "epss.json", result)
    print(f"[EPSS] Получено оценок: {len(result)}")
    return result


# =========================
# 6. БДУ ФСТЭК (локальный vullist.xlsx)
# =========================
def load_bdu() -> Dict[str, Dict[str, Any]]:
    bdu_file = BDU_DIR / "vullist.xlsx"
    if not bdu_file.exists():
        print(f"[БДУ] Файл {bdu_file} не найден — поля БДУ останутся пустыми (положите его и перезапустите скрипт).")
        return {}

    print(f"[БДУ] Чтение {bdu_file}...")
    # В vullist.xlsx обычно 2 служебные строки сверху
    df = pd.read_excel(bdu_file, header=2)
    bdu_by_cve: Dict[str, Dict[str, Any]] = {}

    for _, row in df.iterrows():
        other_ids = str(row.get("Идентификаторы других систем описаний уязвимости", ""))
        cves = re.findall(r"CVE-\d{4}-\d{4,7}", other_ids)
        if not cves:
            continue
        rec = {
            "bdu_id": str(row.get("Идентификатор", "")).strip(),
            "published_bdu": str(row.get("Дата публикации", "")).strip()[:10],
            "cvss2": str(row.get("Уровень опасности уязвимости", "")),
            "cvss_raw": str(row.get("Уровень опасности уязвимости", "")),
            "cvss3_raw": str(row.get("CVSS 3.0", "")) if "CVSS 3.0" in df.columns else "",
            "cvss4_raw": str(row.get("CVSS 4.0", "")) if "CVSS 4.0" in df.columns else "",
            "cwe_bdu": str(row.get("Тип ошибки CWE", "")) if "Тип ошибки CWE" in df.columns else "",
        }
        for c in cves:
            bdu_by_cve[c] = rec

    print(f"[БДУ] Проиндексировано записей с CVE: {len(bdu_by_cve)}")
    return bdu_by_cve


# =========================
# 7. Парсинг метрик NVD
# =========================
def parse_nvd_metrics(cve: Dict[str, Any]) -> Dict[str, Any]:
    metrics = cve.get("metrics", {})
    cvss31_nvd, cvss31_nvd_vec = "", ""
    cvss31_cna, cvss31_cna_vec, cvss_cna_ver = "", "", ""
    cvss40, cvss40_vec = "", ""

    for m in metrics.get("cvssMetricV31", []):
        score = m.get("cvssData", {}).get("baseScore", "")
        vec = m.get("cvssData", {}).get("vectorString", "")
        if m.get("type") == "Primary" or m.get("source") == "nvd@nist.gov":
            cvss31_nvd, cvss31_nvd_vec = score, vec
        elif not cvss31_cna:
            cvss31_cna, cvss31_cna_vec, cvss_cna_ver = score, vec, "3.1"

    for m in metrics.get("cvssMetricV30", []):
        score = m.get("cvssData", {}).get("baseScore", "")
        vec = m.get("cvssData", {}).get("vectorString", "")
        if not cvss31_cna:
            cvss31_cna, cvss31_cna_vec, cvss_cna_ver = score, vec, "3.0"

    for m in metrics.get("cvssMetricV40", []):
        cvss40 = m.get("cvssData", {}).get("baseScore", "")
        cvss40_vec = m.get("cvssData", {}).get("vectorString", "")
        break

    cwes = []
    cwe_sources = []
    for w in cve.get("weaknesses", []):
        src = w.get("source", "")
        for desc in w.get("description", []):
            val = desc.get("value", "")
            if val:
                cwes.append(val)
                cwe_sources.append("NVD" if src == "nvd@nist.gov" else src)

    return {
        "cvss31_nvd": cvss31_nvd,
        "cvss31_nvd_vec": cvss31_nvd_vec,
        "cvss31_cna": cvss31_cna,
        "cvss31_cna_vec": cvss31_cna_vec,
        "cvss_cna_ver": cvss_cna_ver,
        "cvss40": cvss40,
        "cvss40_vec": cvss40_vec,
        "cwe": "; ".join(dict.fromkeys(cwes)),
        "cwe_source": "; ".join(dict.fromkeys(cwe_sources)),
    }


def extract_osv_fix_info(vuln: Dict[str, Any]) -> Tuple[str, str, str]:
    affected_ranges = []
    fixed_versions = []
    for aff in vuln.get("affected", []):
        pkg_name = aff.get("package", {}).get("name", "")
        for r in aff.get("ranges", []):
            for ev in r.get("events", []):
                if "introduced" in ev:
                    affected_ranges.append(f"{pkg_name}>={ev['introduced']}")
                if "fixed" in ev:
                    fixed_versions.append(f"{pkg_name} {ev['fixed']}")
    fix_commits = [
        ref.get("url", "")
        for ref in vuln.get("references", [])
        if "commit" in ref.get("url", "")
    ]
    return "; ".join(affected_ranges), "; ".join(fixed_versions), "; ".join(fix_commits[:3])


def build_table(start_dt: date, end_dt: date) -> None:
    snapshot_date = date.today().isoformat()
    nvd_data, _ = fetch_nvd(start_dt, end_dt)
    osv_data = fetch_osv()
    bdu_data = load_bdu()
    kev_map = fetch_kev()

    # Собираем все CVE из NVD и псевдонимов OSV
    all_cves: Set[str] = set(nvd_data.keys())
    osv_by_cve: Dict[str, Dict[str, Any]] = {}
    osv_standalone: List[Dict[str, Any]] = []

    for v in osv_data:
        aliases = v.get("aliases", [])
        cves = [a for a in aliases if a.startswith("CVE-")]
        if cves:
            for c in cves:
                all_cves.add(c)
                osv_by_cve[c] = v
        else:
            osv_standalone.append(v)

    ghsa_data = fetch_ghsa(all_cves)
    ghsa_by_cve: Dict[str, Dict[str, Any]] = {}
    ghsa_standalone: List[Dict[str, Any]] = []

    for g in ghsa_data.values():
        cid = g.get("cve_id")
        if cid:
            all_cves.add(cid)
            ghsa_by_cve[cid] = g
        else:
            ghsa_standalone.append(g)

    epss_map = fetch_epss(all_cves)

    rows: List[Dict[str, Any]] = []

    # 1. Все строки, у которых есть CVE
    for cve_id in sorted(all_cves):
        nvd = nvd_data.get(cve_id)
        osv = osv_by_cve.get(cve_id)
        ghsa = ghsa_by_cve.get(cve_id)
        bdu = bdu_data.get(cve_id)
        epss = epss_map.get(cve_id, {})

        nm = parse_nvd_metrics(nvd) if nvd else {}
        aff_str, fix_ver, fix_commit = extract_osv_fix_info(osv) if osv else ("", "", "")

        rows.append({
            "cve_id": cve_id,
            "ghsa_id": ghsa.get("ghsa_id", "") if ghsa else "",
            "osv_id": osv.get("id", "") if osv else "",
            "bdu_id": bdu.get("bdu_id", "") if bdu else "",
            "in_nvd": bool(nvd),
            "in_ghsa": bool(ghsa),
            "in_osv": bool(osv),
            "in_bdu": bool(bdu),
            "published_cve": nvd.get("published", "")[:10] if nvd else "",
            "published_ghsa": ghsa.get("published_at", "")[:10] if ghsa else "",
            "published_bdu": bdu.get("published_bdu", "") if bdu else "",
            "cwe": nm.get("cwe", "") or ("; ".join(ghsa.get("cwes", [])) if ghsa and isinstance(ghsa.get("cwes"), list) and isinstance(ghsa["cwes"][0] if ghsa["cwes"] else "", str) else ""),
            "cwe_source": nm.get("cwe_source", ""),
            "cvss31_nvd": nm.get("cvss31_nvd", ""),
            "cvss31_nvd_vec": nm.get("cvss31_nvd_vec", ""),
            "cvss31_cna": nm.get("cvss31_cna", ""),
            "cvss31_cna_vec": nm.get("cvss31_cna_vec", ""),
            "cvss_cna_ver": nm.get("cvss_cna_ver", ""),
            "cvss40": nm.get("cvss40", ""),
            "cvss_bdu": bdu.get("cvss3_raw", "") if bdu else "",
            "cvss_bdu_version": "3.0" if (bdu and bdu.get("cvss3_raw")) else "",
            "epss": epss.get("epss", ""),
            "epss_percentile": epss.get("percentile", ""),
            "epss_date": epss.get("date", ""),
            "in_kev": cve_id in kev_map,
            "kev_date_added": kev_map.get(cve_id, ""),
            "affected": aff_str,
            "fixed_version": fix_ver,
            "fix_commit": fix_commit,
            "fix_date": "",
            "reporter": "",
            "channel": "GHSA" if ghsa else ("NVD" if nvd else "OSV"),
            "snapshot_date": snapshot_date,
        })

    # 2. Бюллетени GHSA без CVE
    seen_standalone_ghsa = set()
    for g in ghsa_standalone:
        gid = g.get("ghsa_id", "")
        if not gid or gid in seen_standalone_ghsa:
            continue
        seen_standalone_ghsa.add(gid)
        rows.append({
            "cve_id": "",
            "ghsa_id": gid,
            "osv_id": "",
            "bdu_id": "",
            "in_nvd": False,
            "in_ghsa": True,
            "in_osv": False,
            "in_bdu": False,
            "published_cve": "",
            "published_ghsa": g.get("published_at", "")[:10],
            "published_bdu": "",
            "cwe": "",
            "cwe_source": "GHSA",
            "cvss31_nvd": "",
            "cvss31_nvd_vec": "",
            "cvss31_cna": "",
            "cvss31_cna_vec": "",
            "cvss_cna_ver": "",
            "cvss40": "",
            "cvss_bdu": "",
            "cvss_bdu_version": "",
            "epss": "",
            "epss_percentile": "",
            "epss_date": "",
            "in_kev": False,
            "kev_date_added": "",
            "affected": "",
            "fixed_version": "",
            "fix_commit": "",
            "fix_date": "",
            "reporter": "",
            "channel": "GHSA",
            "snapshot_date": snapshot_date,
        })

    df = pd.DataFrame(rows)
    out_csv = DATA_DIR / "jupyter_vulns.csv"
    out_xlsx = DATA_DIR / "jupyter_vulns.xlsx"
    df.to_csv(out_csv, index=False, encoding="utf-8-sig")
    df.to_excel(out_xlsx, index=False)

    print(f"\n[ГОТОВО] Всего строк в таблице: {len(df)}")
    print(f"Сохранено в:\n  - {out_csv}\n  - {out_xlsx}")


def main() -> None:
    ensure_dirs()
    parser = argparse.ArgumentParser(description="Сбор уязвимостей Jupyter (Вариант 15)")
    parser.add_argument("--start", default="2020-01-01", help="Начало периода (YYYY-MM-DD)")
    parser.add_argument("--end", default="2026-12-19", help="Конец периода (YYYY-MM-DD)")
    args = parser.parse_args()

    start_dt = datetime.strptime(args.start, "%Y-%m-%d").date()
    end_dt = datetime.strptime(args.end, "%Y-%m-%d").date()
    build_table(start_dt, end_dt)


if __name__ == "__main__":
    main()