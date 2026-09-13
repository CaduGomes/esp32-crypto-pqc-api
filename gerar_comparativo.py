#!/usr/bin/env python3
"""
gerar_comparativo.py — Página HTML comparativa de todas as assinaturas medidas.

Junta as capturas definitivas (baseline clássico, PQC da tese e as 3 fases do
modo exploratório) e gera uma página única com:
  - comparativo por operação (KeyGen/Sign/Verify): N, média, melhor/pior caso,
    p99, tamanhos, energia por operação, nível NIST, heap/stack;
  - detalhe por algoritmo, com uma linha por tamanho de mensagem e o bloco de cauda;
  - glossário (tipo, padronização, uso provável, uso em IoT).

Critérios iguais aos do gerar_relatorio.py: média = média das médias por tamanho
(sem a cauda); energia = P média da janela F2 do config × tempo médio.

Tamanhos de artefato: vêm do log (liboqs). Clássicos, LMS e XMSS usam valores
nominais — para wolfSSL o firmware registra o tamanho do buffer PEM (808/3260 B),
não o da chave.

Uso:
    python3 gerar_comparativo.py [-o docs/assinaturas-esp32c6.html]
"""
import argparse
import json
import os
import statistics
from collections import defaultdict

from analyze_pqc_stats import load_rows, percentile
from analyze_energia import mwh
from gerar_relatorio import energy_per_config, parse_artifacts

AQUI = os.path.dirname(os.path.abspath(__file__))
R = os.path.join(AQUI, "resultados_energia", "energia_")
TEMPLATE = os.path.join(AQUI, "tools", "comparativo_template.html")
RUNS = [
    ("20260623_124610", "Baseline clássico (N=10 uniforme)"),
    ("20260624_085939", "Tese — PQC curado (N estratificado)"),
    ("20260912_151758", "Exploratório — fase 1"),
    ("20260912_174847", "Exploratório — fase 2"),
    ("20260913_110109", "Exploratório — fase 3 (perfil UOV)"),
]

# config -> metadados (nome, família, lib, nível, padrão, tamanhos nominais p/ clássicos)
META = {
 "MBEDTLS_RSA_2048_SHA256":        dict(name="RSA-2048", fam="classico", lib="mbedTLS", lvl=None, sec="112 bits clássicos · quebrado por Shor", std="PKCS#1 v1.5", sizes=(256, 256, None)),
 "MBEDTLS_ECDSA_P256_SHA256":      dict(name="ECDSA P-256", fam="classico", lib="mbedTLS", lvl=None, sec="128 bits clássicos · quebrado por Shor", std="FIPS 186-5", sizes=(72, 65, 32)),
 "WOLFSSL_LIB_ECDSA_P256_SHA256":  dict(name="ECDSA P-256", fam="classico", lib="wolfSSL", lvl=None, sec="128 bits clássicos · quebrado por Shor", std="FIPS 186-5", sizes=(72, 65, 32)),
 "MICROECC_LIB_ECDSA_P256_SHA256": dict(name="ECDSA P-256", fam="classico", lib="micro-ecc", lvl=None, sec="128 bits clássicos · quebrado por Shor", std="FIPS 186-5", sizes=(64, 64, 32)),
 "WOLFSSL_LIB_EDDSA_25519":        dict(name="Ed25519", fam="classico", lib="wolfSSL", lvl=None, sec="≈128 bits clássicos · quebrado por Shor", std="RFC 8032", sizes=(64, 32, 32)),
 "LIBOQS_ML_DSA_44":   dict(name="ML-DSA-44", fam="reticulado", lib="liboqs", lvl=2, std="FIPS 204"),
 "LIBOQS_ML_DSA_65":   dict(name="ML-DSA-65", fam="reticulado", lib="liboqs", lvl=3, std="FIPS 204"),
 "LIBOQS_ML_DSA_87":   dict(name="ML-DSA-87", fam="reticulado", lib="liboqs", lvl=5, std="FIPS 204"),
 "LIBOQS_FALCON_512":  dict(name="Falcon-512", fam="reticulado", lib="liboqs", lvl=1, std="FN-DSA (FIPS 206, rascunho)"),
 "LIBOQS_FALCON_1024": dict(name="Falcon-1024", fam="reticulado", lib="liboqs", lvl=5, std="FN-DSA (FIPS 206, rascunho)"),
 "LIBOQS_SPHINCS_SHA2_128F": dict(name="SPHINCS+-SHA2-128f", fam="hash", lib="liboqs", lvl=1, std="Submissão r3.1 (2022)"),
 "LIBOQS_SLH_DSA_SHA2_128F": dict(name="SLH-DSA-SHA2-128f", fam="hash", lib="liboqs", lvl=1, std="FIPS 205"),
 "LIBOQS_SPHINCS_SHA2_128S": dict(name="SPHINCS+-SHA2-128s", fam="hash", lib="liboqs", lvl=1, std="Submissão r3.1 (2022)"),
 "WOLFSSL_LMS_L1_H10_W4":    dict(name="LMS H10 W4", fam="hash-estado", lib="wolfSSL", lvl=5, lvl_approx=True, std="SP 800-208 (SHA-256/256)", override=(2512, 60, None)),
 "WOLFSSL_XMSS_SHA2_10_256": dict(name="XMSS-SHA2_10_256", fam="hash-estado", lib="wolfSSL", lvl=5, lvl_approx=True, std="SP 800-208 (SHA-256/256)", override=(2500, 68, None)),
 "LIBOQS_MAYO_1":        dict(name="MAYO-1", fam="multivariada", lib="liboqs", lvl=1, std="Onramp NIST, 3ª rodada"),
 "LIBOQS_MAYO_2":        dict(name="MAYO-2", fam="multivariada", lib="liboqs", lvl=1, std="Onramp NIST, 3ª rodada"),
 "LIBOQS_SNOVA_24_5_4":  dict(name="SNOVA-24-5-4", fam="multivariada", lib="liboqs", lvl=1, std="Onramp NIST, 3ª rodada"),
 "LIBOQS_SNOVA_25_8_3":  dict(name="SNOVA-25-8-3", fam="multivariada", lib="liboqs", lvl=1, std="Onramp NIST, 3ª rodada"),
 "LIBOQS_UOV_OV_IP_PKC_SKC": dict(name="UOV-Ip-pkc-skc", fam="multivariada", lib="liboqs", lvl=1, std="Onramp NIST, 3ª rodada"),
}

def stats(times):
    return dict(n=len(times), mean=statistics.fmean(times), med=statistics.median(times),
                min=min(times), max=max(times), p95=percentile(times, 95), p99=percentile(times, 99),
                sd=statistics.stdev(times) if len(times) > 1 else 0.0)

def coletar():
    algos, repro = [], {}
    for ts, label in RUNS:
        base = R + ts
        rows = [r for r in load_rows([base + "_c6.csv"]) if r["time_us"] > 0]
        energy, idle = energy_per_config(base)
        arts = parse_artifacts(base)
        order = []
        for r in rows:
            if r["config"] not in order:
                order.append(r["config"])
        for cfg in order:
            m = META[cfg]
            if cfg == "LIBOQS_SPHINCS_SHA2_128F" and ts == "20260912_151758":
                # já medido no run da tese; guardamos só a reprodução
                sg = [r["time_us"] for r in rows if r["config"] == cfg and r["operation"] == "Sign"]
                repro[cfg] = dict(run=ts, sign_mean=statistics.fmean(sg))
                continue
            e = energy.get(cfg, {})
            pm, pl = e.get("p_med"), e.get("p_liq")
            ops = {}
            for op in ("KeyGen", "Sign", "Verify"):
                rs = [r for r in rows if r["config"] == cfg and r["operation"] == op]
                if not rs:
                    continue
                sweep = defaultdict(list)
                tail = []
                for r in rs:
                    (tail if r["type"] == "TailFixed256" else sweep[r["string_size"]]).append(r)
                all_t = [r["time_us"] for r in rs]
                s = stats(all_t)
                # média com peso igual por tamanho (sem a cauda) — critério do gerar_relatorio
                s["mean"] = statistics.fmean([statistics.fmean([r["time_us"] for r in v]) for v in sweep.values()])
                s["heap"] = statistics.fmean([r["heap"] for r in rs])
                s["stack"] = statistics.fmean([r["stack"] for r in rs])
                s["heap_max"] = max(r["heap"] for r in rs)
                s["stack_max"] = max(r["stack"] for r in rs)
                s["e_tot"] = mwh(pm, s["mean"]) if pm else None
                s["e_liq"] = mwh(pl, s["mean"]) if pm else None
                by_size = []
                if op != "KeyGen":
                    for size in sorted(sweep):
                        t = [r["time_us"] for r in sweep[size]]
                        x = stats(t)
                        x["size"] = size
                        x["e_tot"] = mwh(pm, x["mean"]) if pm else None
                        x["heap"] = statistics.fmean([r["heap"] for r in sweep[size]])
                        x["stack"] = statistics.fmean([r["stack"] for r in sweep[size]])
                        by_size.append(x)
                s["sizes"] = by_size
                if tail:
                    x = stats([r["time_us"] for r in tail])
                    x["e_tot"] = mwh(pm, x["mean"]) if pm else None
                    s["tail"] = x
                ops[op] = s
            sizes = m.get("override") or arts.get(cfg) or m.get("sizes")
            algos.append(dict(
                id=cfg, name=m["name"], fam=m["fam"], lib=m["lib"], lvl=m["lvl"],
                lvl_approx=m.get("lvl_approx", False), sec=m.get("sec"), std=m["std"],
                sig=sizes[0], pk=sizes[1], sk=sizes[2], sizes_nominal=("override" in m) or cfg not in arts,
                run=ts, run_label=label, p_med=pm, p_liq=pl, idle=idle, ops=ops))

    return dict(algos=algos, repro=repro, runs=[dict(ts=t, label=l) for t, l in RUNS])


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("-o", "--saida", default=os.path.join(AQUI, "docs", "assinaturas-esp32c6.html"))
    args = ap.parse_args()
    dados = coletar()
    html = open(TEMPLATE, encoding="utf-8").read().replace(
        "__DATA__", json.dumps(dados, ensure_ascii=False, separators=(",", ":")))
    with open(args.saida, "w", encoding="utf-8") as fh:
        fh.write(html)
    n = sum(o["n"] for a in dados["algos"] for o in a["ops"].values())
    print(f"Página gerada: {args.saida}")
    print(f"  {len(dados['algos'])} algoritmos · {n} medições · {len(RUNS)} capturas")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
