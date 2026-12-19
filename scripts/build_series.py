#!/usr/bin/env python3
"""Gera data/cumulative.json a partir do CSV diário (líquido de REJECTED).

Uso:
    python3 scripts/build_series.py <daily.csv> <saida.json> [--cutoff AAAA-MM-DD] [--check]

Sem --cutoff, o corte é o último dia UTC completo (ontem).
--check compara os totais de validação da especificação e imprime as diferenças.
"""
import argparse
import csv
import datetime as dt
import json
import os
import sys
from collections import defaultdict

FIRST_YEAR = 2022
REFERENCE = {
    "value": 66000,
    "label": "FIRST Mid-Year Vulnerability Forecast Update, June 15th",
    "source": "https://www.first.org",
    "verified": False,  # constante mantida à mão; não é lida da fonte
}
# Totais de validação da especificação (corte 2026-12-18, sem REJECTED).
EXPECTED_CUTOFF = "2026-12-18"
EXPECTED = {2022: 24999, 2023: 28847, 2024: 39924, 2025: 48149, 2026: 121833}
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def load_net(path: str) -> dict[dt.date, int]:
    net: dict[dt.date, int] = defaultdict(int)
    with open(path, encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            day = dt.date.fromisoformat(row["date"])
            net[day] += int(row["total"]) - int(row["rejected"])
    return net


def year_series(net, year: int, cutoff: dt.date) -> dict:
    start = dt.date(year, 1, 1)
    last = min(dt.date(year, 12, 31), cutoff)
    cumulative, running, day = [], 0, start
    while day <= last:
        running += net.get(day, 0)
        cumulative.append(running)
        day += dt.timedelta(days=1)
    days = len(cumulative)
    return {
        "year": year,
        "total": running,
        "days": days,
        "avg": round(running / days, 1),
        "closed": last == dt.date(year, 12, 31),
        "cumulative": cumulative,
    }


def milestones(current: dict, prior_totals: list[tuple[str, int]]) -> list[dict]:
    """Primeiro dia em que o acumulado do ano corrente atinge cada alvo."""
    start = dt.date(current["year"], 1, 1)
    out = []
    targets = prior_totals + [("66,000 (FIRST)", REFERENCE["value"])]
    for name, target in targets:
        for i, value in enumerate(current["cumulative"]):
            if value >= target:
                when = start + dt.timedelta(days=i)
                out.append({
                    "target": name,
                    "value": target,
                    "date": when.isoformat(),
                    "label": f"Surpassed {name} on {MONTHS[when.month - 1]} {when.day:02d}",
                })
                break
    return out


def check(years: list[dict], cutoff: dt.date) -> None:
    if cutoff.isoformat() != EXPECTED_CUTOFF:
        print(f"[check] corte {cutoff} difere de {EXPECTED_CUTOFF}; comparação só para anos fechados.",
              file=sys.stderr)
    print(f"{'Ano':<6}{'Calculado':>12}{'Esperado':>12}{'Dif.':>8}", file=sys.stderr)
    for y in years:
        exp = EXPECTED.get(y["year"])
        if exp is None or (not y["closed"] and cutoff.isoformat() != EXPECTED_CUTOFF):
            continue
        print(f"{y['year']:<6}{y['total']:>12,}{exp:>12,}{y['total'] - exp:>+8,}", file=sys.stderr)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("csv_in")
    ap.add_argument("json_out")
    ap.add_argument("--cutoff")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    if args.cutoff:
        cutoff = dt.date.fromisoformat(args.cutoff)
    else:
        cutoff = dt.datetime.now(dt.timezone.utc).date() - dt.timedelta(days=1)

    net = load_net(args.csv_in)
    current_year = cutoff.year
    years = [year_series(net, y, cutoff) for y in range(FIRST_YEAR, current_year + 1)]
    current = years[-1]
    prior = [(str(y["year"]), y["total"]) for y in years[:-1]]

    doc = {
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "cutoff": cutoff.isoformat(),
        "source": "CVE Program (cvelistV5), datePublished in UTC, excluding REJECTED records",
        "reference": REFERENCE,
        "years": years,
        "milestones": milestones(current, prior),
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.json_out)), exist_ok=True)
    with open(args.json_out, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, separators=(",", ":"))

    if args.check:
        check(years, cutoff)


if __name__ == "__main__":
    main()
