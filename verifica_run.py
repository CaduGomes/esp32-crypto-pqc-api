#!/usr/bin/env python3
"""
Pós-voo: diz se um run é APROVEITÁVEL antes de você analisar os números.

Motivo de existir: em 07/set/2026 o C6 sofreu brownout e reiniciou no meio de
um run de 5,4 h. O bench_energia.py não detecta isso — ele seguiu gravando uma
SEGUNDA passada por cima, subalimentada, por 2h20. Ninguém percebeu porque
nada no pipeline checava.

Quatro verificações:
  1. REBOOT   — o log tem que ter exatamente 1 'Calling app_main()'
  2. TENSÃO   — deriva e mínima do trilho na janela do run
  3. VALIDAÇÃO— roundtrip e rejeição por config (##VALIDATION##)
  4. N        — contagem de medições por (config, operação) contra o plano

Uso:  python3 verifica_run.py [base]
      base = resultados_energia/energia_AAAAMMDD_HHMMSS  (sem sufixo)
      sem argumento, pega o run mais recente.
"""
import csv
import glob
import os
import re
import statistics
import sys
import time

OUTDIR = "resultados_energia"
V_MIN_ABS = 3.35
DERIVA_MAX = 1.5      # % — os runs bons de junho ficaram em -0,99% em 9,4 h


def acha_base():
    if len(sys.argv) > 1:
        return sys.argv[1].rstrip("_").replace("_c6.csv", "").replace("_c6.log", "")
    cands = sorted(glob.glob(os.path.join(OUTDIR, "*_c6.log")), key=os.path.getmtime)
    if not cands:
        sys.exit(f"nenhum run em {OUTDIR}/")
    return cands[-1][:-len("_c6.log")]


def sec_reboot(log):
    if not os.path.exists(log):
        return None, "log ausente"
    n = 0
    primeiro_reset = None
    for line in open(log, errors="replace"):
        if "Calling app_main()" in line:
            n += 1
        if primeiro_reset is None and ("Brownout detector" in line or "rst:0x" in line and n >= 1):
            m = re.match(r"([0-9.]+)\t", line)
            if "Brownout detector" in line:
                primeiro_reset = float(m.group(1)) if m else 0
    if n == 1:
        return True, "1 boot — sem reinício"
    if n == 0:
        return False, "nenhum 'Calling app_main()': o C6 não chegou a rodar"
    extra = ""
    if primeiro_reset:
        extra = f" — BROWNOUT às {time.strftime('%H:%M:%S', time.localtime(primeiro_reset))}"
    return False, f"{n} boots: o firmware REINICIOU e regravou por cima{extra}"


def sec_tensao(ina):
    if not os.path.exists(ina):
        return None, "sem _ina.csv (run só do C6?)"
    vs = []
    r = csv.reader(open(ina))
    try:
        hdr = next(r)
        vi = hdr.index("voltage_V")
    except (StopIteration, ValueError):
        return None, "header inesperado"
    for x in r:
        if len(x) > vi:
            try:
                v = float(x[vi])
            except ValueError:
                continue
            if 2.0 < v < 6.0:
                vs.append(v)
    if len(vs) < 50:
        return None, f"só {len(vs)} amostras de tensão"
    n = max(len(vs) // 10, 1)
    ini, ult = statistics.mean(vs[:n]), statistics.mean(vs[-n:])
    dv = 100 * (ult - ini) / ini
    msg = f"{ini:.3f} -> {ult:.3f} V (min {min(vs):.3f}, deriva {dv:+.2f}%)"
    return (min(vs) >= V_MIN_ABS and dv >= -DERIVA_MAX), msg


def sec_validacao(log):
    if not os.path.exists(log):
        return None, "log ausente"
    pat = re.compile(r"##VALIDATION## name=(\S+) roundtrip_ok=(\d+) roundtrip_total=(\d+)"
                     r" neg_ok=(\d+) neg_total=(\d+)")
    achou = []
    for line in open(log, errors="replace"):
        m = pat.search(line)
        if m:
            achou.append(m.groups())
    if not achou:
        return None, "nenhum ##VALIDATION## (run interrompido antes do fim?)"
    linhas, ok = [], True
    for name, ro, rt, no, nt in achou:
        bom = ro == rt and no == nt
        ok &= bom
        linhas.append(f"      {'OK  ' if bom else 'FALHA'} {name:28} "
                      f"roundtrip {ro}/{rt}  rejeicao {no}/{nt}")
    return ok, f"{len(achou)} configs validados\n" + "\n".join(linhas)


PLANO = {  # (n_keygen, n_sign_total, n_verify_total) no modo estratificado cheio
    "SPHINCS": (30, 270, 270), "SLH_DSA": (30, 270, 270),
    "MAYO": (30, 1900, 270), "SNOVA": (30, 1900, 270), "UOV": (30, 1900, 270),
    "LMS": (5, 270, 270), "XMSS": (5, 270, 270),
}


def plano_de(cfg):
    if "128S" in cfg or "192S" in cfg or "256S" in cfg:
        return (30, 27, 270)          # N_SLOW_SIGN
    for k, v in PLANO.items():
        if k in cfg:
            return v
    return None


def sec_contagem(c6):
    if not os.path.exists(c6):
        return None, "sem _c6.csv"
    agg = {}
    for r in csv.DictReader(open(c6)):
        agg.setdefault(r["Config"], {}).setdefault(r["Operation"], 0)
        agg[r["Config"]][r["Operation"]] += 1
    if not agg:
        return None, "_c6.csv vazio"
    linhas, completos = [], 0
    for cfg in sorted(agg):
        got = [agg[cfg].get(o, 0) for o in ("KeyGen", "Sign", "Verify")]
        want = plano_de(cfg)
        if want is None:
            linhas.append(f"      ?     {cfg:28} {got} (sem plano conhecido)")
            continue
        bom = all(g >= w for g, w in zip(got, want))
        completos += bom
        linhas.append(f"      {'OK  ' if bom else 'FALTA'} {cfg:28} "
                      f"KeyGen {got[0]}/{want[0]}  Sign {got[1]}/{want[1]}  "
                      f"Verify {got[2]}/{want[2]}")
    cab = f"{completos} de {len(agg)} configs completos"
    return (completos, len(agg)), cab + "\n" + "\n".join(linhas)


def main():
    base = acha_base()
    print(f"run: {base}\n")
    # INTEGRIDADE do run (fatal) vs COBERTURA (quanto foi coletado)
    integridade = [
        ("REBOOT   ", sec_reboot(base + "_c6.log")),
        ("TENSAO   ", sec_tensao(base + "_ina.csv")),
        ("VALIDACAO", sec_validacao(base + "_c6.log")),
    ]
    ruim = incerto = False
    for nome, (ok, msg) in integridade:
        tag = "APROVADO" if ok else ("REPROVADO" if ok is False else "?       ")
        print(f"[{tag}] {nome} {msg}")
        ruim |= ok is False
        incerto |= ok is None

    cob, msg = sec_contagem(base + "_c6.csv")
    if cob is None:
        print(f"[?       ] COBERTURA {msg}")
        incerto = True
        completos = total = 0
    else:
        completos, total = cob
        tag = "APROVADO" if completos == total else "PARCIAL "
        print(f"[{tag}] COBERTURA {msg}")

    print()
    if ruim:
        print("RUN COMPROMETIDO — a integridade reprovou. Nao usar sem entender o porque.")
        print("Se o problema foi reinicio no meio, a parte ANTERIOR ao evento pode ser")
        print("extraida filtrando o _c6.log por host_time (foi o que se fez em 07/set).")
        return 1
    if incerto:
        print("INCONCLUSIVO — faltam arquivos ou o run nao terminou.")
        return 2
    if completos == total:
        print(f"RUN APROVEITAVEL — integridade OK e {total} configs completos.")
        return 0
    print(f"RUN APROVEITAVEL PARCIALMENTE — integridade OK, mas {completos} de {total}")
    print("configs estao completos. Os completos podem ser usados; os demais, re-rodar.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
