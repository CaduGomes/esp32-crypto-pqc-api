#!/usr/bin/env python3
"""gerar_figuras_cap4.py --- Figuras do Cap. 4 da versão final, lidas dos CSV do artigo.

Substitui os valores digitados de gerar_graficos.py (PLANO_ESCRITA_TCC2.md, Q3). Fontes:
  analysis/out/b3_energia_ref256.csv                     potência da janela por configuração
  analysis/out/b3_por_tamanho.csv                      tempo médio por tamanho de mensagem
  resultados_energia/energia_20260624_085939_c6.csv    bloco de 1000 assinaturas do ML-DSA-44
Tamanhos de assinatura: parâmetros dos esquemas (PQC: Tab. memory do artigo, Falcon-512 no
máximo de 752 B; clássicos: Tab. classical, ECDSA em DER de 64 a 72 B).

Uso: python3 thesis/gerar_figuras_cap4.py   (saída em thesis/out/, PDF e PNG)
"""
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

AQUI = Path(__file__).resolve().parent
OUT_ARTIGO = AQUI.parent / "analysis" / "out"
DADOS = AQUI.parent / "resultados_energia" / "energia_20260624_085939_c6.csv"
SAIDA = AQUI / "out"
SAIDA.mkdir(exist_ok=True)

plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Latin Modern Roman", "CMU Serif", "DejaVu Serif"],
    "mathtext.fontset": "cm",
    "axes.labelsize": 12, "xtick.labelsize": 11, "ytick.labelsize": 11, "legend.fontsize": 10,
    "axes.spines.top": False, "axes.spines.right": False,
    "axes.linewidth": 0.8, "lines.linewidth": 2, "savefig.bbox": "tight", "figure.dpi": 150,
})
PQC, PQC_CLARO, CLASSICO, CINZA, TINTA = "#2e7d32", "#8fc18f", "#3b6ea5", "#7f7f7f", "#333333"
SERIES = ["#3b6ea5", "#e08214", "#2e7d32"]  # ordem fixa: azul, laranja, verde


def br(v, casas=1):
    """Vírgula decimal, sem separador de milhar (como no texto da tese)."""
    return f"{v:.{casas}f}".replace(".", ",")


def salvar(fig, nome):
    for ext in ("pdf", "png"):
        fig.savefig(SAIDA / f"{nome}.{ext}", dpi=200)
    plt.close(fig)
    print("  ->", SAIDA / nome)


def fig_potencia():
    """Só PQC: nos clássicos a janela é diluída por registro serial e pausas (Cap. 3), e a
    campanha é outra, então a comparação de potência entre famílias pela janela engana."""
    e = pd.read_csv(OUT_ARTIGO / "b3_energia_ref256.csv").drop_duplicates("esquema")
    e = e[e.campanha == "PQC"].sort_values("P_janela_mW")
    explor = {"ML-DSA-65", "ML-DSA-87", "Falcon-1024"}
    cores = [PQC_CLARO if n in explor else PQC for n in e.esquema]
    rot = [n.replace("SPHINCS+", "SPHINCS$^{+}$") for n in e.esquema]
    fig, ax = plt.subplots(figsize=(8, 3.8))
    y = np.arange(len(e))
    ax.barh(y, e.P_janela_mW, color=cores, height=0.6, edgecolor="white", linewidth=2)
    for yi, v in zip(y, e.P_janela_mW):
        ax.text(v + 1, yi, br(v), va="center", fontsize=10, color=TINTA)
    idle = e.idle_mW.iloc[0]
    ax.axvline(idle, color=CINZA, linestyle="--", linewidth=1)
    ax.text(idle - 1, -0.9, f"repouso: {br(idle)} mW", fontsize=9, color=TINTA, ha="right", va="center")
    ax.set_ylim(-1.4, len(e) - 0.5)
    ax.set_yticks(y, rot)
    ax.set_xlim(0, 160)
    ax.set_xlabel("Potência média da janela (mW)")
    ax.grid(axis="x", linestyle=":", linewidth=0.5)
    ax.set_axisbelow(True)
    from matplotlib.patches import Patch
    ax.legend(handles=[Patch(color=PQC, label="Escopo principal"),
                       Patch(color=PQC_CLARO, label="Exploratório (categorias 3 e 5)")],
              loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=2, frameon=False)
    salvar(fig, "figura_potencia")


def fig_tamanho_assinatura():
    sig = [("Ed25519", 64, CLASSICO), ("ECDSA P-256 (DER)", 72, CLASSICO), ("RSA-2048", 256, CLASSICO),
           ("Falcon-512 (máx.)", 752, PQC), ("ML-DSA-44", 2420, PQC), ("SPHINCS$^{+}$-128f", 17088, PQC)]
    fig, ax = plt.subplots(figsize=(8, 3.8))
    y = np.arange(len(sig))
    ax.barh(y, [s[1] for s in sig], color=[s[2] for s in sig], height=0.6, edgecolor="white", linewidth=2)
    for yi, (n, v, _) in zip(y, sig):
        txt = "64 a 72" if n.startswith("ECDSA") else br(v, 0)
        ax.text(v * 1.08, yi, txt, va="center", fontsize=10, color=TINTA)
    from matplotlib.patches import Patch
    ax.legend(handles=[Patch(color=PQC, label="Pós-quântico"), Patch(color=CLASSICO, label="Clássico")],
              loc="lower right", frameon=False)
    ax.set_xscale("log")
    ax.set_xlim(30, 60000)
    ax.set_yticks(y, [s[0] for s in sig])
    ax.set_xlabel("Tamanho da assinatura (bytes), escala logarítmica")
    ax.grid(axis="x", which="major", linestyle=":", linewidth=0.5)
    ax.set_axisbelow(True)
    salvar(fig, "figura_tamanho_assinatura")


def fig_hash_tamanho():
    t = pd.read_csv(OUT_ARTIGO / "b3_por_tamanho.csv")
    series = [("Falcon-512, assinatura (SHAKE256)", "Falcon-512", "Sign", "o"),
              ("ML-DSA-44, verificação (SHAKE256)", "ML-DSA-44", "Verify", "s"),
              ("SPHINCS$^{+}$-128f, assinatura (SHA-256)", "SPHINCS+-128f", "Sign", "^")]
    fig, ax = plt.subplots(figsize=(7, 4.2))
    for cor, (rot, esq, op, m) in zip(SERIES, series):
        s = t[(t.esquema == esq) & (t.op == op)].sort_values("size")
        d = s["mean"].to_numpy() - s["mean"].iloc[0]
        ax.plot(s["size"], d, color=cor, marker=m, markersize=6, label=rot)
        if op == "Sign":
            ax.annotate(f"≈ +{10 * round(d[-1] / 10):.0f} ms" if d[-1] > 50 else f"+{br(d[-1], 0)} ms", (s["size"].iloc[-1], d[-1]), xytext=(-8, 8 if d[-1] < 50 else -12),
                        textcoords="offset points", ha="right", fontsize=10, color=TINTA)
    ax.set_xticks([32, 2048, 4096, 6144, 8192], ["32", "2048", "4096", "6144", "8192"])
    ax.set_xlabel("Tamanho da mensagem (bytes)")
    ax.set_ylabel("Acréscimo em relação a 32 B (ms)")
    ax.grid(linestyle=":", linewidth=0.5)
    ax.legend(frameon=False, loc="upper left")
    salvar(fig, "figura_hash_tamanho")


def fig_mldsa_escada():
    d = pd.read_csv(DADOS)
    x = np.sort(d[(d.Config == "LIBOQS_ML_DSA_44") & (d.Operation == "Sign")
                  & (d.Type == "TailFixed256")].Time_us.to_numpy(float) / 1e3)
    grupos = np.split(x, np.where(np.diff(x) > 20)[0] + 1)
    passo = float(np.median(np.diff([g.mean() for g in grupos])))
    fig, ax = plt.subplots(figsize=(7, 4.2))
    ax.step(x, np.arange(1, len(x) + 1) / len(x), where="post", color=SERIES[0])
    from matplotlib.ticker import FuncFormatter
    ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: br(v, 1)))
    for p, yy in ((95, 0.40), (99, 0.25)):
        v = np.percentile(x, p)
        ax.axvline(v, color=CINZA, linewidth=0.8, linestyle="--")
        ax.annotate(f"p{p} = {br(v, 0)} ms", (v, yy), xytext=(4, 0), textcoords="offset points", fontsize=10)
    ax.annotate(f"degraus de {br(passo)} ms\n(uma tentativa do laço de rejeição)",
                (grupos[3].min(), 0.607), xytext=(2100, 0.70), textcoords="data", fontsize=10,
                arrowprops=dict(arrowstyle="->", color=TINTA, linewidth=0.8))
    ax.set_xlabel("Tempo de assinatura do ML-DSA-44 a 256 B (ms)")
    ax.set_ylabel("Fração acumulada")
    ax.grid(linestyle=":", linewidth=0.5)
    salvar(fig, "figura_mldsa_escada")
    print(f"     n = {len(x)}, passo = {passo:.2f} ms, mín = {x.min():.1f} ms")


if __name__ == "__main__":
    fig_potencia()
    fig_tamanho_assinatura()
    fig_hash_tamanho()
    fig_mldsa_escada()
