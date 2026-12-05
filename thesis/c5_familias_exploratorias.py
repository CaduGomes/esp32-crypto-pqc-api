"""C5: famílias exploratórias das campanhas de setembro (achados 2, 5 e 6 do plano de 05/10/2026).

Resume MAYO, SNOVA, UOV (liboqs), LMS e XMSS (wolfSSL nativo) e SPHINCS+-SHA2-128s para a tabela do
Apêndice B da tese. Uma campanha por esquema, sempre a mais limpa disponível:
  - 20260912_151758 (fase 1, sem brownout): MAYO-1, MAYO-2, SLH-DSA-SHA2-128f, SPHINCS+-128s;
  - 20260912_174847 (fase 2): SNOVA-24-5-4, SNOVA-25-8-3, LMS, XMSS;
  - 20260913_110109 (fase 3): UOV-Ip-pkc-skc.
Tempo de assinatura e de verificação a 256 B (mesma referência do Cap. 4) e média sobre os nove
tamanhos; KeyGen sobre todas as execuções. Heap e pilha: máximo sobre todas as operações e tamanhos.
Energia pelo mesmo método do artigo: potência média da janela (analysis/out/inventario_potencia_janela.csv,
gerado por inventario_runs.py) x tempo médio. Tamanhos de assinatura e chave lidos da linha
"Tamanhos:" do log do C6; no LMS e no XMSS o log imprime o tamanho do buffer da wolfSSL (808 e 3260 B)
e não o da chave, então a chave pública vem dos parâmetros (RFC 8554: 60 B com o L do HSS; RFC 8391:
68 B com o OID). Build diferente da campanha principal (pilha da task ampliada, outro commit do port):
valores indicativos.

Uso: uv run --with pandas --with numpy --with tabulate python thesis/c5_familias_exploratorias.py
Saídas: thesis/out/c5_familias.csv, out/c5_familias.md
"""
import re
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
FW = REPO / "resultados_energia"
IN = REPO / "analysis" / "out"
OUT = ROOT / "out"
OUT.mkdir(exist_ok=True)
REF = 256

ESQUEMAS = [  # (campanha, config, nome, família)
    ("20260912_151758", "LIBOQS_MAYO_1", "MAYO-1", "Multivariada (MAYO)"),
    ("20260912_151758", "LIBOQS_MAYO_2", "MAYO-2", "Multivariada (MAYO)"),
    ("20260912_174847", "LIBOQS_SNOVA_24_5_4", "SNOVA-24-5-4", "Multivariada (SNOVA)"),
    ("20260912_174847", "LIBOQS_SNOVA_25_8_3", "SNOVA-25-8-3", "Multivariada (SNOVA)"),
    ("20260913_110109", "LIBOQS_UOV_OV_IP_PKC_SKC", "UOV-Ip-pkc-skc", "Multivariada (UOV)"),
    ("20260912_174847", "WOLFSSL_LMS_L1_H10_W4", "LMS (H10, W4)", "Hash com estado"),
    ("20260912_174847", "WOLFSSL_XMSS_SHA2_10_256", "XMSS-SHA2_10_256", "Hash com estado"),
    ("20260912_151758", "LIBOQS_SLH_DSA_SHA2_128F", "SLH-DSA-SHA2-128f", "Hash sem estado"),
    ("20260912_151758", "LIBOQS_SPHINCS_SHA2_128S", "SPHINCS+-128s", "Hash sem estado"),
]
PK_PARAMETRO = {"WOLFSSL_LMS_L1_H10_W4": 60, "WOLFSSL_XMSS_SHA2_10_256": 68}


def tamanhos(camp):
    """Lê do log as linhas 'Tamanhos:' que seguem cada '=== PROFILING: <config> ==='."""
    res, cfg = {}, None
    for linha in (FW / f"energia_{camp}_c6.log").read_text(errors="replace").splitlines():
        m = re.search(r"=== PROFILING: (\S+) ===", linha)
        if m:
            cfg = m.group(1)
        m = re.search(r"Tamanhos: sig=(\d+) \| pubkey=(\d+) \| privkey=(\d+)", linha)
        if m and cfg and cfg not in res:
            res[cfg] = tuple(int(x) for x in m.groups())
    return res


pot = pd.read_csv(IN / "inventario_potencia_janela.csv")
logs, dados, linhas = {}, {}, []
for camp, cfg, nome, fam in ESQUEMAS:
    if camp not in dados:
        dados[camp] = pd.read_csv(FW / f"energia_{camp}_c6.csv")
        logs[camp] = tamanhos(camp)
    d = dados[camp][dados[camp].Config == cfg]
    kg = d[d.Operation == "KeyGen"].Time_us / 1e3
    sg, vf = d[d.Operation == "Sign"], d[d.Operation == "Verify"]
    sg256 = sg[sg.StringSize == REF].Time_us / 1e3
    vf256 = vf[vf.StringSize == REF].Time_us / 1e3
    p = pot[(pot.campanha == camp) & (pot.config == cfg)].iloc[0]
    sig, pk, sk = logs[camp][cfg]
    linhas.append({
        "campanha": camp, "familia": fam, "esquema": nome,
        "assinatura_B": sig, "chave_pub_B": PK_PARAMETRO.get(cfg, pk),
        "keygen_n": len(kg), "keygen_ms": kg.mean(),
        "sign_n_256": len(sg256), "sign_256_ms": sg256.mean(),
        "sign_256_cv_pct": 100 * sg256.std(ddof=1) / sg256.mean(), "sign_256_max_ms": sg256.max(),
        "sign_todos_ms": sg.Time_us.mean() / 1e3, "sign_n": len(sg),
        "sign_todos_mediana_ms": sg.Time_us.median() / 1e3, "sign_todos_min_ms": sg.Time_us.min() / 1e3,
        "sign_todos_max_ms": sg.Time_us.max() / 1e3,
        # LMS: posições (na ordem de execução) das assinaturas acima de 1 s, que mostram a periodicidade
        "sign_picos_1s": (" ".join(str(i) for i in sg.reset_index(drop=True).index[sg.Time_us.to_numpy() > 1e6])
                          if "LMS" in cfg else ""),
        "verify_n_256": len(vf256), "verify_256_ms": vf256.mean(),
        "verify_todos_ms": vf.Time_us.mean() / 1e3, "verify_n": len(vf),
        "heap_max_B": d.HeapUsed.max(), "pilha_max_B": d.StackUsed.max(),
        "P_janela_mW": p.P_janela_mW, "idle_mW": p.idle_mW,
        "E_sign_256_mJ": p.P_janela_mW * sg256.mean() / 1e3,
        "E_verify_256_mJ": p.P_janela_mW * vf256.mean() / 1e3,
    })

res = pd.DataFrame(linhas)
res.to_csv(OUT / "c5_familias.csv", index=False)
(OUT / "c5_familias.md").write_text(
    "# C5: famílias exploratórias (campanhas de setembro)\n\n"
    "Sign e Verify a 256 B (e média dos nove tamanhos); KeyGen sobre todas as execuções; heap e pilha "
    "máximos sobre todas as operações. Energia = P_janela x tempo médio. Build diferente da campanha "
    "principal: valores indicativos.\n\n"
    + res.to_markdown(index=False, floatfmt=".2f") + "\n")
print(res.to_string(index=False))
