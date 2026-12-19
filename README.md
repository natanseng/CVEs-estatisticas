# CVEs por ano: publicações cumulativas

Página estática que compara, dia a dia, o acumulado de CVEs publicadas em cada ano (2022 até o corrente), com marcos de ultrapassagem.

## Componentes

| Arquivo | Função |
|---|---|
| `scripts/count_daily.py` | Lê um clone do `cvelistV5` e gera `date,total,rejected` por dia (UTC). |
| `scripts/build_series.py` | Calcula acumulados, médias, marcos e grava `data/cumulative.json`. |
| `index.html` | Página que lê `data/cumulative.json` (SVG, sem dependências). |
| `.github/workflows/update.yml` | Execução diária: clone raso do `cvelistV5`, cálculo e commit do JSON. |

## Execução local

```bash
git clone --depth 1 https://github.com/CVEProject/cvelistV5.git /tmp/cvelistV5
python3 scripts/count_daily.py /tmp/cvelistV5 /tmp/daily.csv
python3 scripts/build_series.py /tmp/daily.csv data/cumulative.json --cutoff 2026-12-18 --check
python3 -m http.server 8000   # abrir http://localhost:8000
```

`--check` compara com os totais de validação da especificação e imprime as diferenças. Ela só é exata para o corte de 18/12/2026 com o mesmo snapshot do `cvelistV5`.

## Regras de cálculo

- Data de referência: `cveMetadata.datePublished` (10 primeiros caracteres, UTC), não o ano do identificador.
- Registros `state == REJECTED` são descontados.
- Corte padrão: último dia UTC completo.
- Média diária: total ÷ dias decorridos até o corte.
- Marcos: primeiro dia em que o acumulado do ano corrente atinge o total final de cada ano anterior e 66.000.

## Pendências

- **Validação numérica não executada.** Os totais de referência da especificação ainda não foram reproduzidos a partir do `cvelistV5`; o teste feito usou dados sintéticos, só para verificar o código.
- **66.000 (FIRST) não verificado.** O valor é uma constante em `build_series.py` e aparece marcado como não verificado no rodapé. Confirmar na publicação do FIRST antes de divulgar.
- **Fontes divergentes.** O gráfico de referência (Vulners) e os números da especificação (cvelistV5) não são comparáveis diretamente.
- Recortes por severidade (CVSS ≥ 9) e por CISA KEV não estão implementados.
