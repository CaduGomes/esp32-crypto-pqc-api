#!/usr/bin/env python3
"""
Compara a pilha da rodada clássica nova com a de 23/06/2026 (energia_20260623_124610).

O log de 23/06 não tem o auto-teste ##CALIB##, e o artigo divide a pilha dele por 4 por
inferência. Esta rodada mede diretamente: se a pilha nova ficar perto de 1/4 da antiga, a
divisão está confirmada; se ficar perto da antiga, a divisão estava errada.

Uso:  python3 verifica_pilha_classica.py [base]
      base = caminho sem o sufixo (ex.: resultados_energia/energia_AAAAMMDD_HHMMSS_c6)
      sem argumento, usa a captura clássica mais recente.
Saída: 0 = confirma a divisão; 1 = não confirma; 2 = rodada inválida.
"""
import csv
import glob
import os
import re
import statistics
import sys

# Pilha bruta máxima por operação em 23/06, a 256 B (KeyGen não depende do tamanho).
ANTIGO = {
    ("MBEDTLS_ECDSA_P256_SHA256", "KeyGen"): 7328,
    ("MBEDTLS_ECDSA_P256_SHA256", "Sign"): 5696,
    ("MBEDTLS_ECDSA_P256_SHA256", "Verify"): 5552,
    ("WOLFSSL_LIB_ECDSA_P256_SHA256", "KeyGen"): 5552,
    ("WOLFSSL_LIB_ECDSA_P256_SHA256", "Sign"): 5552,
    ("WOLFSSL_LIB_ECDSA_P256_SHA256", "Verify"): 5616,
    ("MICROECC_LIB_ECDSA_P256_SHA256", "KeyGen"): 5488,
    ("MICROECC_LIB_ECDSA_P256_SHA256", "Sign"): 5488,
    ("MICROECC_LIB_ECDSA_P256_SHA256", "Verify"): 5488,
    ("WOLFSSL_LIB_EDDSA_25519", "KeyGen"): 6208,
    ("WOLFSSL_LIB_EDDSA_25519", "Sign"): 7744,
    ("WOLFSSL_LIB_EDDSA_25519", "Verify"): 7424,
    ("MBEDTLS_RSA_2048_SHA256", "KeyGen"): 7328,
    ("MBEDTLS_RSA_2048_SHA256", "Sign"): 5616,
    ("MBEDTLS_RSA_2048_SHA256", "Verify"): 5552,
}


def achar_base():
    if len(sys.argv) > 1:
        return re.sub(r"\.(csv|log)$", "", sys.argv[1])
    candidatos = glob.glob("resultados_energia/energia_*_c6.csv") + glob.glob("resultados_c6/c6_*.csv")
    candidatos = [c for c in candidatos if os.path.getsize(c) and "MBEDTLS_RSA_2048" in open(c, errors="replace").read()]
    if not candidatos:
        sys.exit("Nenhuma captura clássica encontrada.")
    return max(candidatos, key=os.path.getmtime)[:-4]


def main():
    base = achar_base()
    print(f"Rodada: {base}")
    log = open(base + ".log", errors="replace").read()

    invalida = []
    if "##CALIB## RESULTADO=OK" not in log:
        invalida.append("o log não tem ##CALIB## RESULTADO=OK")
    boots = log.count("Calling app_main()")
    if boots != 1:
        invalida.append(f"o log tem {boots} execuções de app_main (esperado: 1)")
    if "BENCHMARK FINALIZADO" not in log:
        invalida.append("o log não chegou a BENCHMARK FINALIZADO")
    calib = re.search(r"##CALIB## buf_esperado_bytes=(\d+) stack_medido_bytes=(\d+)", log)
    if calib:
        print(f"Auto-teste: {calib[2]} B medidos para {calib[1]} B esperados")

    novo = {}
    for r in csv.DictReader(open(base + ".csv", errors="replace")):
        if r["Operation"] == "KeyGen" or r["StringSize"] == "256":
            chave = (r["Config"], r["Operation"])
            if chave in ANTIGO:
                novo[chave] = max(novo.get(chave, 0), int(float(r["StackUsed"])))
    faltando = sorted(set(ANTIGO) - set(novo))
    if faltando:
        invalida.append(f"faltam {len(faltando)} combinações no CSV, ex.: {faltando[0]}")

    print(f"\n{'Configuração':32} {'Op':7} {'23/06':>7} {'23/06÷4':>8} {'Novo':>7} {'Novo/23/06':>11}")
    razoes = []
    for chave, antigo in ANTIGO.items():
        if chave in novo:
            razao = novo[chave] / antigo
            razoes.append(razao)
            print(f"{chave[0]:32} {chave[1]:7} {antigo:7} {antigo // 4:8} {novo[chave]:7} {razao:11.2f}")

    if invalida:
        print("\nRODADA INVÁLIDA:")
        for motivo in invalida:
            print(f"  - {motivo}")
        return 2

    mediana = statistics.median(razoes)
    print(f"\nRazão mediana novo/23/06: {mediana:.2f} (faixa {min(razoes):.2f} a {max(razoes):.2f})")
    if mediana <= 0.4:
        print("RESULTADO: CONFIRMA a divisão por 4.")
        return 0
    if mediana >= 0.7:
        print("RESULTADO: REFUTA a divisão por 4; os valores de 23/06 não estavam inflados.")
    else:
        print("RESULTADO: INCONCLUSIVO; a razão não está perto de 0,25 nem de 1.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
