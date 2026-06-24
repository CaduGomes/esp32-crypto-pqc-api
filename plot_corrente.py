#!/usr/bin/env python3
"""
plot_corrente.py — Gera o "perfil transiente de corrente" por operação (item T7)
a partir das capturas conjuntas de energia do INA226 (bench_energia.py).

Enquanto analyze_energia.py / gerar_relatorio.py reduzem a captura a energia média
(E = P × t, método Lima 2025), aqui o foco é a SÉRIE TEMPORAL bruta: a corrente
(mA) ao longo do tempo, com as janelas de cada algoritmo destacadas. Útil para
visualizar picos/transientes de cada esquema PQC na bancada.

Entradas (em resultados_energia/, prefixo base `energia_<timestamp>`):
  - <base>_ina.csv   : host_time,ts_ms,voltage_V,current_mA,current_net_mA,power_mW,energy_mWh
  - <base>_marks.csv : host_time,kind,fase,idx,total,name (progress fase=2 = início de cada config)

Janela de cada config: do host_time do progress fase=2 daquela config até o do
próximo progress fase=2 (ou bench_end, na última config).

Uso:
    python3 plot_corrente.py            # usa a captura mais recente
    python3 plot_corrente.py resultados_energia/energia_<ts>

Saída: figuras PNG (150 dpi) + PDF (vetorial) em pictures/perfil_corrente/.
"""
import csv
import glob
import os
import sys

# Diretório de saída das figuras.
OUT_DIR = os.path.join("pictures", "perfil_corrente")


def latest_base():
    """Captura mais recente em resultados_energia/ (mesma convenção do gerar_relatorio.py)."""
    inas = sorted(glob.glob("resultados_energia/energia_*_ina.csv"))
    return inas[-1][: -len("_ina.csv")] if inas else None


def load_ina(path):
    """Lê o CSV do INA. Retorna lista de (host_time, current_mA) ordenada por tempo.

    Usa current_net_mA (já descontado o offset de bancada) quando disponível e
    não-vazio; caso contrário cai para current_mA.
    """
    rows = []
    with open(path, newline="") as fh:
        r = csv.DictReader(fh)
        for d in r:
            try:
                ht = float(d["host_time"])
            except (ValueError, KeyError, TypeError):
                continue
            corr = None
            net = d.get("current_net_mA")
            if net is not None and net.strip() != "":
                try:
                    corr = float(net)
                except ValueError:
                    corr = None
            if corr is None:
                raw = d.get("current_mA")
                if raw is not None and raw.strip() != "":
                    try:
                        corr = float(raw)
                    except ValueError:
                        corr = None
            if corr is None:
                continue
            rows.append((ht, corr))
    rows.sort()
    return rows


def load_marks(path):
    """Lê o CSV de marcadores.

    Retorna (janelas, bench_end), onde janelas é uma lista ordenada de
    (name, t_ini, t_fim) — uma por config — derivada dos marcadores progress fase=2.
    A última janela é fechada em bench_end (ou no fim das amostras, tratado pelo caller).
    """
    progs = []  # (host_time, name) das marcas progress fase=2
    bench_end = None
    with open(path, newline="") as fh:
        for d in csv.DictReader(fh):
            kind = d.get("kind", "")
            if kind == "bench_end":
                try:
                    bench_end = float(d["host_time"])
                except (ValueError, KeyError, TypeError):
                    pass
                continue
            if kind != "progress":
                continue
            try:
                if int(d["fase"]) != 2:
                    continue
                progs.append((float(d["host_time"]), d["name"]))
            except (ValueError, KeyError, TypeError):
                continue
    progs.sort()
    janelas = []
    for i, (ht, name) in enumerate(progs):
        t_fim = progs[i + 1][0] if i + 1 < len(progs) else None  # última: fechada depois
        janelas.append([name, ht, t_fim])
    return janelas, bench_end


def nome_curto(name):
    """Remove o prefixo LIBOQS_ do nome do algoritmo, p/ rótulos mais limpos."""
    return name[len("LIBOQS_"):] if name.startswith("LIBOQS_") else name


def slug(name):
    """Versão segura p/ nome de arquivo."""
    s = nome_curto(name)
    return "".join(c if (c.isalnum() or c in "-_") else "_" for c in s)


def plot_geral(plt, ina, janelas, t0_bench, png_path, pdf_path):
    """Figura de visão geral: corrente da captura inteira + janelas destacadas."""
    xs = [ht - t0_bench for (ht, _) in ina]
    ys = [c for (_, c) in ina]

    fig, ax = plt.subplots(figsize=(12, 5))
    ax.plot(xs, ys, linewidth=0.6, color="#1f77b4")

    # Paleta cíclica para distinguir as janelas das configs.
    cores = plt.cm.tab10.colors
    for i, (name, t_ini, t_fim) in enumerate(janelas):
        x_ini = t_ini - t0_bench
        x_fim = t_fim - t0_bench
        cor = cores[i % len(cores)]
        ax.axvspan(x_ini, x_fim, color=cor, alpha=0.10)
        ax.axvline(x_ini, color=cor, linewidth=0.8, alpha=0.6)
        # Rótulo do algoritmo no topo da faixa.
        ax.text((x_ini + x_fim) / 2, 0.98, nome_curto(name),
                transform=ax.get_xaxis_transform(), rotation=90,
                ha="center", va="top", fontsize=8, color=cor)

    ax.set_xlabel("Tempo relativo ao início do bench (s)")
    ax.set_ylabel("Corrente (mA)")
    ax.set_title("Perfil transiente de corrente — visão geral da captura")
    ax.grid(True, alpha=0.3)
    fig.tight_layout()
    fig.savefig(png_path, dpi=150)
    fig.savefig(pdf_path)
    plt.close(fig)


def plot_config(plt, ina, name, t_ini, t_fim, t0_bench, png_path, pdf_path):
    """Figura ampliada (zoom) da janela de uma config: o perfil transiente do esquema."""
    pts = [(ht, c) for (ht, c) in ina if t_ini <= ht < t_fim]
    if not pts:
        return False
    xs = [ht - t0_bench for (ht, _) in pts]
    ys = [c for (_, c) in pts]

    fig, ax = plt.subplots(figsize=(11, 4.5))
    ax.plot(xs, ys, linewidth=0.7, color="#d62728")
    ax.set_xlabel("Tempo relativo ao início do bench (s)")
    ax.set_ylabel("Corrente (mA)")
    ax.set_title(f"Perfil transiente de corrente — {nome_curto(name)}")
    ax.grid(True, alpha=0.3)
    fig.tight_layout()
    fig.savefig(png_path, dpi=150)
    fig.savefig(pdf_path)
    plt.close(fig)
    return True


def main():
    # 1) matplotlib (backend Agg, sem display).
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib não encontrado. Instale com:\n"
              "    pip install matplotlib", file=sys.stderr)
        return 1

    # 2) Resolve a base da captura.
    base = sys.argv[1] if len(sys.argv) > 1 else latest_base()
    if not base:
        print("Nenhuma captura encontrada em resultados_energia/.", file=sys.stderr)
        return 1
    base = base.rstrip("_")

    ina_path = f"{base}_ina.csv"
    marks_path = f"{base}_marks.csv"
    for p in (ina_path, marks_path):
        if not os.path.isfile(p):
            print(f"Arquivo não encontrado: {p}", file=sys.stderr)
            return 1

    # 3) Carrega os dados.
    try:
        ina = load_ina(ina_path)
        janelas, bench_end = load_marks(marks_path)
    except OSError as e:
        print(f"Erro ao ler captura: {e}", file=sys.stderr)
        return 1

    if not ina:
        print(f"Sem amostras de corrente em {ina_path}.", file=sys.stderr)
        return 1
    if not janelas:
        print(f"Nenhuma janela de config (progress fase=2) em {marks_path}.", file=sys.stderr)
        return 1

    # Fecha a janela da última config no fim do bench (ou no fim das amostras).
    t_fim_ultima = bench_end if bench_end else ina[-1][0]
    if janelas[-1][2] is None:
        janelas[-1][2] = t_fim_ultima

    # Origem do eixo X = início do bench (1ª janela da fase 2).
    t0_bench = janelas[0][1]

    # 4) Garante o diretório de saída.
    os.makedirs(OUT_DIR, exist_ok=True)

    gerados = []

    # (a) Visão geral.
    png = os.path.join(OUT_DIR, "perfil_geral.png")
    pdf = os.path.join(OUT_DIR, "perfil_geral.pdf")
    plot_geral(plt, ina, janelas, t0_bench, png, pdf)
    gerados += [png, pdf]

    # (b) Zoom por config.
    sem_amostras = []
    for name, t_ini, t_fim in janelas:
        s = slug(name)
        png = os.path.join(OUT_DIR, f"perfil_{s}.png")
        pdf = os.path.join(OUT_DIR, f"perfil_{s}.pdf")
        ok = plot_config(plt, ina, name, t_ini, t_fim, t0_bench, png, pdf)
        if ok:
            gerados += [png, pdf]
        else:
            sem_amostras.append(nome_curto(name))

    # 5) Resumo.
    print(f"Captura: {os.path.basename(base)}")
    print(f"Amostras de corrente: {len(ina)} | configs: {len(janelas)}")
    print(f"Figuras geradas ({len(gerados)}) em {OUT_DIR}/:")
    for g in gerados:
        print(f"  {os.path.abspath(g)}")
    if sem_amostras:
        print(f"Aviso: sem amostras na janela de: {', '.join(sem_amostras)}",
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
