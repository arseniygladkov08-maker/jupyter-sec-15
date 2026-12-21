# Безопасность Jupyter в ИИ-сервисе (Вариант 15)

Исследование уязвимостей `notebook`, `jupyterlab`, `jupyter_server` за 2020–2026 гг.

## Запуск
```bash
pip install -r requirements.txt
py collect.py --start 2020-01-01 --end 2026-12-19
py analyze.py
py make_stix.py
py make_risks.py
py nbconvert_policy_demo.py