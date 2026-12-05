#!/usr/bin/env python3
"""gerar_tabelas_apendice.py --- Tabela do Apêndice B (tempo por tamanho) e tabela das famílias exploratórias (Cap. 4).

Lê analysis/out/b3_por_tamanho.csv (gerado por b3_b6_reanalise.py, a mesma fonte da
tabela tab:app_sign/tab:app_verify do artigo) e escreve thesis/out/tab_por_tamanho.tex em português,
com vírgula decimal e sem separador de milhar. Lê também thesis/out/c5_familias.csv (gerado por
thesis/c5_familias_exploratorias.py) e escreve thesis/out/tab_familias.tex (Seção sec:res_familias).

Uso: python3 thesis/gerar_tabelas_apendice.py
(Na tese, a saída fica em aftertext/ e chapters/; o comentário de cabeçalho dos .tex foi mantido.)
"""
import csv
from pathlib import Path

AQUI = Path(__file__).resolve().parent
CSV = AQUI.parent / "analysis" / "out" / "b3_por_tamanho.csv"
SAIDA = AQUI / "out" / "tab_por_tamanho.tex"
SAIDA.parent.mkdir(exist_ok=True)

TAMANHOS = [32, 64, 128, 256, 512, 1024, 2048, 4096, 8192]
ESQUEMAS = ["ML-DSA-44", "Falcon-512", "SPHINCS+-128f", "ML-DSA-65", "ML-DSA-87", "Falcon-1024",
            "RSA-2048", "ECDSA P-256", "Ed25519"]


def nome(e):
    return e.replace("SPHINCS+", "SPHINCS\\textsuperscript{+}").replace("_", "\\_")


def br(v):
    return f"{v:.1f}".replace(".", ",")


dados = {}
with open(CSV) as f:
    for r in csv.DictReader(f):
        dados[(r["esquema"], r["op"], int(r["size"]))] = float(r["mean"])


def tabela(op, legenda, rotulo, fonte):
    cab = " & ".join(f"\\textbf{{{t}}}" for t in TAMANHOS)
    linhas = ""
    for e in ESQUEMAS:
        if e == "ML-DSA-65":
            linhas += "        \\midrule\n"
        if e == "RSA-2048":
            linhas += "        \\midrule\n"
        linhas += f"        {nome(e)} & " + " & ".join(br(dados[(e, op, t)]) for t in TAMANHOS) + " \\\\\n"
    return (f"\\begin{{table}}[htb]\n    \\centering\n    \\caption{{{legenda}}}\n    \\label{{{rotulo}}}\n"
            f"    \\footnotesize\n    \\setlength{{\\tabcolsep}}{{3pt}}\n"
            f"    \\begin{{tabular}}{{l{'r' * len(TAMANHOS)}}}\n        \\toprule\n"
            f"        \\textbf{{Algoritmo}} & {cab} \\\\\n        \\midrule\n{linhas}        \\bottomrule\n"
            f"    \\end{{tabular}}\n    \\par\\smallskip\n    \\fonte{{{fonte}}}\n\\end{{table}}\n")


texto = ("% Gerado por graficos/gerar_tabelas_apendice.py a partir de b3_por_tamanho.csv. Não editar à mão.\n"
         + tabela("Sign", "Tempo médio de assinatura (ms) por tamanho de mensagem (bytes).", "tab:ap_sign",
                  "Elaborada pelo autor. ML-DSA: 100 execuções por tamanho da varredura de tamanhos (o bloco de "
                  "1000 assinaturas a 256~B, usado na Tabela~\\ref{tab:tempo_n1}, fica de fora); Falcon e "
                  "SPHINCS\\textsuperscript{+}: 30; clássicos: 10.")
         + "\n"
         + tabela("Verify", "Tempo médio de verificação (ms) por tamanho de mensagem (bytes).", "tab:ap_verify",
                  "Elaborada pelo autor. 30 execuções por tamanho nos esquemas pós-quânticos e 10 nos clássicos."))
SAIDA.write_text(texto)
print(f"escrito {SAIDA}")

# ------------------------------------------------------------------ famílias exploratórias
CSV_FAM = AQUI / "out" / "c5_familias.csv"  # gerado por thesis/c5_familias_exploratorias.py
SAIDA_FAM = AQUI / "out" / "tab_familias.tex"


def ms(v):
    v = float(v)
    return br(v) if v < 1000 else f"{v:.0f}"


def kib(v):
    return br(float(v) / 1024)


with open(CSV_FAM) as f:
    fam = list(csv.DictReader(f))

linhas, anterior = "", None
for r in fam:
    grupo = r["familia"].split(" (")[0]
    if anterior is not None and grupo != anterior:
        linhas += "        \\midrule\n"
    anterior = grupo
    linhas += ("        " + " & ".join([
        nome(r["esquema"]), r["assinatura_B"], r["chave_pub_B"], ms(r["keygen_ms"]), ms(r["sign_256_ms"]),
        ms(r["sign_256_max_ms"]), ms(r["verify_256_ms"]), kib(r["heap_max_B"]), kib(r["pilha_max_B"]),
        ms(r["E_sign_256_mJ"]), ms((float(r["P_janela_mW"]) - float(r["idle_mW"])) * float(r["sign_256_ms"]) / 1000)])
        + " \\\\\n")

P = [float(r["P_janela_mW"]) for r in fam]
texto_fam = (
    "% Gerado por graficos/gerar_tabelas_apendice.py a partir de c5_familias.csv. Não editar à mão.\n"
    "\\begin{table}[htb]\n    \\centering\n"
    "    \\caption{Outras famílias e variantes da categoria~1 (exploratório): tamanhos, tempo a 256~B, memória e energia da assinatura.}\n"
    "    \\label{tab:familias}\n    \\footnotesize\n    \\setlength{\\tabcolsep}{2pt}\n"
    "    \\begin{tabular}{lrrrrrrrrrr}\n        \\toprule\n"
    "        \\textbf{Esquema} & \\textbf{Assin.} & \\textbf{Ch.\\ púb.} & \\textbf{KeyGen} & \\textbf{Sign} & "
    "\\textbf{Máx.} & \\textbf{Verify} & \\textbf{\\emph{Heap}} & \\textbf{Pilha} & \\multicolumn{2}{c}{\\textbf{$E_\\text{Sign}$ (mJ)}} \\\\\n"
    "        & (B) & (B) & (ms) & (ms) & (ms) & (ms) & (KiB) & (KiB) & total & líq. \\\\\n"
    "        \\midrule\n" + linhas + "        \\bottomrule\n    \\end{tabular}\n    \\par\\smallskip\n"
    "    \\fonte{Elaborada pelo autor (campanhas exploratórias; valores indicativos). "
    "Energia líquida descontado o repouso de cada campanha. Chave pública do LMS e do XMSS pelos parâmetros (RFC~8554 e RFC~8391).}\n\\end{table}\n")
SAIDA_FAM.write_text(texto_fam)
print(f"escrito {SAIDA_FAM}")

