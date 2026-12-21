import json
from pathlib import Path
import pandas as pd
from stix2 import (
    AttackPattern,
    Bundle,
    CourseOfAction,
    ExternalReference,
    Identity,
    Indicator,
    Relationship,
    Software,
)
from stix2.v21 import Vulnerability

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
RAW_DIR = DATA_DIR / "raw"
STIX_DIR = BASE_DIR / "stix"
STIX_DIR.mkdir(parents=True, exist_ok=True)

TARGET_CVE = "CVE-2026-44727"


def load_nvd_entry(cve_id: str) -> dict:
    nvd_path = RAW_DIR / "nvd_accepted.json"
    if not nvd_path.exists():
        return {}
    data = json.loads(nvd_path.read_text(encoding="utf-8"))
    for item in data:
        if item.get("id") == cve_id:
            return item
    return {}


def main() -> None:
    df = pd.read_csv(DATA_DIR / "jupyter_vulns.csv", encoding="utf-8-sig")
    row_df = df[df["cve_id"] == TARGET_CVE]
    if row_df.empty:
        raise ValueError(f"{TARGET_CVE} не найдена в data/jupyter_vulns.csv")
    row = row_df.iloc[0].to_dict()

    nvd = load_nvd_entry(TARGET_CVE)
    desc = ""
    for d in nvd.get("descriptions", []):
        if d.get("lang") == "en":
            desc = d.get("value", "")
            break
    if not desc:
        desc = f"Vulnerability {TARGET_CVE} in Jupyter component."

    ext_refs = [
        ExternalReference(
            source_name="NVD",
            external_id=TARGET_CVE,
            url=f"https://nvd.nist.gov/vuln/detail/{TARGET_CVE}",
        )
    ]
    ghsa_id = str(row.get("ghsa_id", "")).strip()
    if ghsa_id and ghsa_id != "nan":
        ext_refs.append(
            ExternalReference(
                source_name="GHSA",
                external_id=ghsa_id,
                url=f"https://github.com/advisories/{ghsa_id}",
            )
        )
    fix_commit = str(row.get("fix_commit", "")).strip()
    if fix_commit and fix_commit != "nan":
        first_url = fix_commit.split(";")[0].strip()
        if first_url:
            ext_refs.append(
                ExternalReference(source_name="fix_commit", url=first_url)
            )

    identity = Identity(
        name="Курсовая работа СПиКБез, вариант 15 (Jupyter)",
        identity_class="organization",
    )

    vuln = Vulnerability(
        name=TARGET_CVE,
        description=desc,
        external_references=ext_refs,
        created_by_ref=identity.id,
    )

    software = Software(
        name="Jupyter",
    )

    attack_pattern = AttackPattern(
        name="Exploitation of Jupyter Vulnerability",
        description="Атака на компонент Jupyter через уязвимость " + TARGET_CVE,
        external_references=[
            ExternalReference(
                source_name="mitre-attack",
                external_id="T1190",
                url="https://attack.mitre.org/techniques/T1190/",
            )
        ],
        created_by_ref=identity.id,
    )

    fixed_ver = str(row.get("fixed_version", "")).strip()
    coa_desc = (
        f"Обновить затронутый компонент Jupyter до исправленной версии ({fixed_ver})."
        if fixed_ver and fixed_ver != "nan"
        else "Обновить затронутый компонент Jupyter до исправленной версии и ограничить доступ."
    )
    mitigation = CourseOfAction(
        name=f"Устранение {TARGET_CVE}",
        description=coa_desc,
        created_by_ref=identity.id,
    )

    indicator = Indicator(
        name=f"Подозрительная активность, связанная с {TARGET_CVE}",
        description="Аномальные HTTP-запросы к веб-интерфейсу или API Jupyter, соответствующие вектору эксплуатации.",
        indicator_types=["malicious-activity"],
        pattern="[network-traffic:dst_port = 8888]",
        pattern_type="stix",
        valid_from="2026-01-01T00:00:00Z",
        created_by_ref=identity.id,
    )

    rels = [
        Relationship(vuln, "related-to", software, created_by_ref=identity.id),
        Relationship(attack_pattern, "targets", vuln, created_by_ref=identity.id),
        Relationship(mitigation, "mitigates", vuln, created_by_ref=identity.id),
        Relationship(indicator, "indicates", attack_pattern, created_by_ref=identity.id),
    ]

    bundle = Bundle(objects=[identity, vuln, software, attack_pattern, mitigation, indicator, *rels])
    out_path = STIX_DIR / f"{TARGET_CVE}.stix.json"
    out_path.write_text(bundle.serialize(pretty=True), encoding="utf-8")
    print(f"[ГОТОВО] STIX 2.1 сохранён: {out_path} (объектов: {len(bundle.objects)})")


if __name__ == "__main__":
    main()