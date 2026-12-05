# Thesis figures and tables

Scripts that generate the figures and tables of the undergraduate thesis (UFSC, 2026) that are not
produced directly by `../analysis`. Outputs are in Portuguese (decimal comma), as in the thesis.
They only read files versioned in this repository and write to `thesis/out/`.

| Script | Reads | Writes |
|---|---|---|
| `c5_familias_exploratorias.py` | `resultados_energia/energia_202609*_c6.{csv,log}`, `analysis/out/inventario_potencia_janela.csv` | `out/c5_familias.{csv,md}` |
| `gerar_tabelas_apendice.py` | `analysis/out/b3_por_tamanho.csv`, `out/c5_familias.csv` | `out/tab_por_tamanho.tex` (Appendix B), `out/tab_familias.tex` (Chapter 4) |
| `gerar_figuras_cap4.py` | `analysis/out/b3_energia_ref256.csv`, `analysis/out/b3_por_tamanho.csv`, `resultados_energia/energia_20260624_085939_c6.csv` | `out/figura_*.{pdf,png}` (Chapter 4) |

## How to run

From the repository root, after the `analysis` scripts (see `analysis/README.md`); the order matters
because `gerar_tabelas_apendice.py` reads the CSV written by `c5_familias_exploratorias.py`:

```bash
uv run --with pandas --with numpy --with matplotlib --with tabulate python thesis/c5_familias_exploratorias.py
uv run --with pandas --with numpy --with matplotlib --with tabulate python thesis/gerar_tabelas_apendice.py
uv run --with pandas --with numpy --with matplotlib --with tabulate python thesis/gerar_figuras_cap4.py
```

(or `pip install pandas numpy matplotlib tabulate` and run them with `python3`).
The tables (`.tex`, `.csv`) and the PNG figures in `out/` were checked byte for byte against the ones used in the final version of the thesis (the PDFs differ only in their creation date).
