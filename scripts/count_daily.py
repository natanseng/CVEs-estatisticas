#!/usr/bin/env python3
"""Conta CVEs por data de publicação (UTC) a partir de um clone do cvelistV5.

Uso:
    python3 scripts/count_daily.py <raiz_do_cvelistV5> <saida.csv>

Saída (CSV): date,total,rejected
    total    = todos os registros publicados naquele dia (inclui REJECTED)
    rejected = registros com state == REJECTED
    líquido  = total - rejected
"""
import csv
import json
import os
import re
import sys
from collections import Counter

DAY = re.compile(r"^\d{4}-\d{2}-\d{2}$")
MAX_UNREADABLE_RATIO = 0.001  # acima de 0,1% de arquivos ilegíveis, a execução aborta


def main(root: str, out_path: str) -> None:
    cves_dir = os.path.join(root, "cves")
    if not os.path.isdir(cves_dir):
        sys.exit(f"Pasta não encontrada: {cves_dir}")

    total, rejected = Counter(), Counter()
    files = unreadable = no_date = 0

    for dirpath, _, names in os.walk(cves_dir):
        for name in names:
            if not (name.startswith("CVE-") and name.endswith(".json")):
                continue
            files += 1
            try:
                with open(os.path.join(dirpath, name), encoding="utf-8") as fh:
                    record = json.load(fh)
                meta = record["cveMetadata"]
                day = (meta.get("datePublished") or "")[:10]
                state = meta.get("state")
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                unreadable += 1
                continue
            if not DAY.match(day):
                no_date += 1
                continue
            total[day] += 1
            if state == "REJECTED":
                rejected[day] += 1

    if files == 0:
        sys.exit("Nenhum arquivo CVE-*.json encontrado.")
    if unreadable / files > MAX_UNREADABLE_RATIO:
        sys.exit(f"Abortado: {unreadable} de {files} arquivos ilegíveis.")

    with open(out_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["date", "total", "rejected"])
        for day in sorted(total):
            writer.writerow([day, total[day], rejected[day]])

    print(
        f"arquivos={files} ilegiveis={unreadable} sem_data={no_date} dias={len(total)}",
        file=sys.stderr,
    )


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
