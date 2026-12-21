from pathlib import Path
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

RISKS = [
    {
        "id": "У-01",
        "threat": "Хранимый XSS через nbconvert HTML с выходом к /api/* и RCE в ядре (CVE-2026-44727)",
        "source": "УБИ.015; CWE-79; CAPEC-63; ATT&CK T1190; ATLAS AML.T0049",
        "asset": "Сессия аналитика, cookie, ядро Python, /api/*",
        "boundary": "Б2",
        "attacker": "Аналитик / автор ноутбука (Н1)",
        "likelihood_before": "Средняя",
        "impact_before": "Высокий",
        "risk_before": "Высокий",
        "treatment": "Снизить",
        "measure": "Обновление jupyter-server до >= 2.20.0; флаг c.ServerApp.nbconvert_csp_sandbox = True",
        "verification": "Если запросить /nbconvert/html/test.ipynb, то в ответе есть заголовок Content-Security-Policy с директивой sandbox allow-scripts",
        "where_verified": "Стенд (evidence/results.txt)",
        "lifecycle": "Сборка, CI, эксплуатация",
        "risk_after": "Низкий",
        "owner": "ИТ / платформа ML",
    },
    {
        "id": "У-02",
        "threat": "Прямая prompt injection к локальной LLM из ячейки ноутбука",
        "source": "OWASP LLM01:2025; MITRE ATLAS AML.T0051",
        "asset": "Целостность ответов LLM и подсказок",
        "boundary": "Б5",
        "attacker": "Аналитик (Н1)",
        "likelihood_before": "Высокая",
        "impact_before": "Средний",
        "risk_before": "Высокий",
        "treatment": "Снизить",
        "measure": "Разделение системных инструкций и пользовательского ввода, валидация вывода перед использованием",
        "verification": "Если отправить промпт с инструкцией игнорировать политику, то системные правила сохраняются и метка чужого документа не утекает",
        "where_verified": "CI (проект теста)",
        "lifecycle": "Проектирование, CI",
        "risk_after": "Средний",
        "owner": "Владелец LLM-сервиса",
    },
    {
        "id": "У-03",
        "threat": "Косвенная prompt injection через загруженный документ или ноутбук",
        "source": "OWASP LLM01:2025; УБИ.179; ATLAS AML.T0051",
        "asset": "База знаний RAG, ответы аналитику",
        "boundary": "Б4, Б5",
        "attacker": "Автор стороннего документа / редактор (Н1)",
        "likelihood_before": "Средняя",
        "impact_before": "Средний",
        "risk_before": "Средний",
        "treatment": "Снизить",
        "measure": "Карантин и ручное утверждение внешних документов до индексации в RAG",
        "verification": "Если загрузить черновик с уникальной меткой без утверждения, то его нет в выдаче поиска и промпте LLM",
        "where_verified": "CI (проект теста)",
        "lifecycle": "Проектирование, эксплуатация",
        "risk_after": "Средний",
        "owner": "Владелец базы знаний",
    },
    {
        "id": "У-04",
        "threat": "Подмена весов модели или PyPI-пакета в цепочке поставок",
        "source": "УБИ.222; OWASP LLM03:2025; ATT&CK T1195",
        "asset": "Образ контейнера, веса модели, зависимости",
        "boundary": "Б6",
        "attacker": "Поставщик артефакта (Н2)",
        "likelihood_before": "Низкая",
        "impact_before": "Высокий",
        "risk_before": "Средний",
        "treatment": "Снизить",
        "measure": "Проверка подписи и зафиксированных хешей (lock-файл), безопасные форматы весов, том read-only/noexec",
        "verification": "Если изменить хеш артефакта в тестовом реестре, то сборка/загрузчик блокирует запуск и пишет событие в журнал",
        "where_verified": "CI (сборка)",
        "lifecycle": "Сборка, поставка",
        "risk_after": "Низкий",
        "owner": "DevOps / безопасность поставки",
    },
    {
        "id": "У-05",
        "threat": "Нарушение изоляции контейнера Jupyter и доступ к узлу хоста",
        "source": "УБИ.225; ATT&CK T1611",
        "asset": "Хост-система, соседние контейнеры пользователей",
        "boundary": "Б7",
        "attacker": "Скомпрометированный процесс / оператор (Н2)",
        "likelihood_before": "Низкая",
        "impact_before": "Высокий",
        "risk_before": "Средний",
        "treatment": "Снизить",
        "measure": "Запуск от непривилегированного UID, сброс capabilities (CapEff=0), профиль seccomp, read-only для системных каталогов",
        "verification": "Если проверить процесс внутри контейнера, то CapEff=0, seccomp активен и запись в /usr/lib запрещена",
        "where_verified": "Стенд (проверка прав процесса)",
        "lifecycle": "Развёртывание",
        "risk_after": "Низкий",
        "owner": "Платформа / инфраструктура",
    },
    {
        "id": "У-06",
        "threat": "Исчерпание CPU/RAM/GPU через ресурсоёмкие вычисления в ноутбуке",
        "source": "УБИ.140; OWASP LLM10:2025; ATT&CK T1499",
        "asset": "Кластер инференса и узлы JupyterHub",
        "boundary": "Б3, Б7",
        "attacker": "Аналитик (Н1)",
        "likelihood_before": "Средняя",
        "impact_before": "Средний",
        "risk_before": "Средний",
        "treatment": "Снизить",
        "measure": "Квоты CPU/RAM/GPU на контейнер, тайм-ауты ядра и лимиты запросов к API",
        "verification": "Если превысить выделенный лимит памяти/запросов, то контейнер ограничивается cgroups/429, а соседний пользователь продолжает работу",
        "where_verified": "CI / эксплуатация",
        "lifecycle": "Развёртывание, эксплуатация",
        "risk_after": "Низкий",
        "owner": "Платформа / DevOps",
    },
]

def main() -> None:
    df = pd.DataFrame(RISKS)
    out_csv = DATA_DIR / "risks.csv"
    out_xlsx = DATA_DIR / "risks.xlsx"
    df.to_csv(out_csv, index=False, encoding="utf-8-sig")
    df.to_excel(out_xlsx, index=False)
    print(f"[ГОТОВО] Реестр угроз сохранён ({len(df)} строк):\n  - {out_csv}\n  - {out_xlsx}")

if __name__ == "__main__":
    main()