#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
flash_footprint.py — Footprint de Flash incremental por esquema PQC (item T2).

PROPÓSITO
---------
O firmware de benchmark compila TODOS os esquemas PQC numa imagem única, então
o `idf.py size` agregado não diz quanto de Flash CADA esquema custa isoladamente.
Este script resolve isso compilando o firmware várias vezes, habilitando UM
esquema PQC de cada vez (mais um build "baseline" sem nenhum esquema), e calcula
o custo incremental de Flash de cada esquema como:

    Flash_incremental(esquema) = Flash_total(baseline + esquema) - Flash_total(baseline)

A liboqs compartilha bastante código (Keccak/SHA-2/SHA-3, infraestrutura comum).
Esse código compartilhado é linkado uma única vez e fica contabilizado no
BASELINE — NÃO é atribuído a nenhum esquema individual. Assim o "incremental"
reflete só o que o esquema acrescenta (sua implementação específica + tabelas).

COMO FUNCIONA
-------------
Para cada configuração (baseline e cada esquema):
  1. Reescreve `components/liboqs/include/oqs/oqsconfig.h` ligando/desligando os
     `#define OQS_ENABLE_SIG_<nome>` apropriados (sempre com backup + restore).
  2. Roda, num subprocess isolado:
         bash -lc '. <idf>/export.sh && PQC_BENCH=1 idf.py reconfigure build && idf.py size'
  3. Parseia a saída do `idf.py size` (.text/.rodata/.data/.bss + total de Flash).

No FINAL (try/finally garantido, inclusive em Ctrl+C / erro), o header original
é SEMPRE restaurado a partir do backup.

ATENÇÃO: builds do ESP-IDF são lentos (minutos cada) e exigem o toolchain
exportado. Use --dry-run para validar o plano sem buildar nem tocar no header.

Pré-requisitos para execução real: ESP-IDF v5.5.1 exportável em --idf-dir e
WOLFSSL_ROOT apontando para o source tree do wolfSSL (ver README).
"""

import argparse
import csv
import datetime
import os
import re
import shutil
import subprocess
import sys
import tempfile

# Raiz do projeto = diretório-pai de tools/ (onde fica o CMakeLists.txt do projeto).
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OQSCONFIG_PATH = os.path.join(
    PROJECT_ROOT, "components", "liboqs", "include", "oqs", "oqsconfig.h"
)
# CMakeLists do componente liboqs: neste port os fontes de cada família são
# selecionados por file(GLOB_RECURSE ...), NÃO pelos defines do oqsconfig.h.
# Logo, isolar um esquema exige comentar os blocos GLOB das famílias indesejadas
# (o oqsconfig.h sozinho deixa os .c no build → binários idênticos; ver gotcha).
CMAKELISTS_PATH = os.path.join(
    PROJECT_ROOT, "components", "liboqs", "CMakeLists.txt"
)
# Família -> nome da variável GLOB no CMakeLists (file(GLOB_RECURSE <var> ...) +
# list(APPEND srcs ${<var>})). Granularidade do isolamento é por FAMÍLIA: o glob
# `src/sig/ml_dsa/*.c` pega 44/65/87 juntos. Como o escopo do TCC tem um esquema
# por família, o incremental medido é o da família do esquema.
FAMILY_CMAKE_SRCS = {
    "sphincs": "sphincs_srcs",
    "ml_dsa": "mldsa_srcs",
    "falcon": "falcon_srcs",
    "slh_dsa": "slhdsa_srcs",
}
RESULTS_DIR = os.path.join(PROJECT_ROOT, "resultados_flash")

# Esquemas curados do escopo do TCC (Nível 1) — mesmos do pqc_configs[].
DEFAULT_SCHEMES = [
    "ml_dsa_44",
    "falcon_512",
    "sphincs_sha2_128f_simple",
]

# Mapeia o nome curto do esquema para o grupo genérico que precisa ficar ligado
# para a família compilar. Sem o grupo, os arquivos da família não entram no build.
SCHEME_FAMILY_GROUP = {
    "ml_dsa": "OQS_ENABLE_SIG_ML_DSA",
    "falcon": "OQS_ENABLE_SIG_FALCON",
    "sphincs": "OQS_ENABLE_SIG_SPHINCS",
    "slh_dsa": "OQS_ENABLE_SIG_SLH_DSA",
}

# Todos os grupos genéricos de família que aparecem no header.
ALL_FAMILY_GROUPS = sorted(set(SCHEME_FAMILY_GROUP.values()))

# Regex de uma linha de define de habilitação de esquema/grupo no oqsconfig.h.
# Captura tanto `#define X 1` quanto `#define X 0` e linhas comentadas `// #define X 1`.
ENABLE_LINE_RE = re.compile(
    r"^(?P<lead>\s*)(?P<comment>//\s*)?#define\s+(?P<name>OQS_ENABLE_SIG_\w+)\s+(?P<val>\d+)\s*$"
)


def family_group_for_scheme(scheme):
    """Retorna o grupo genérico de família para um esquema (ex.: ml_dsa_44 -> OQS_ENABLE_SIG_ML_DSA)."""
    s = scheme.lower()
    for prefix, group in SCHEME_FAMILY_GROUP.items():
        if s.startswith(prefix):
            return group
    return None


def family_key_for_scheme(scheme):
    """Chave de família p/ o CMakeLists (ex.: ml_dsa_44 -> 'ml_dsa'). None se baseline."""
    if scheme is None:
        return None
    s = scheme.lower()
    for fam in FAMILY_CMAKE_SRCS:
        if s.startswith(fam):
            return fam
    return None


def build_cmakelists(original_text, enabled_families):
    """
    Reescreve o CMakeLists do liboqs comentando os blocos GLOB das famílias NÃO
    habilitadas (e garantindo ativos os das habilitadas). `enabled_families` é um
    conjunto de chaves de FAMILY_CMAKE_SRCS (ex.: {'ml_dsa'}); baseline = vazio.
    Sem isso o oqsconfig.h sozinho não remove os .c do build (ver gotcha).
    """
    patterns = {}
    for fam, var in FAMILY_CMAKE_SRCS.items():
        glob_re = re.compile(
            r"^(?P<lead>\s*)(?:#\s*)?(?P<body>file\(GLOB_RECURSE\s+" + re.escape(var) + r"\b.*)$"
        )
        append_re = re.compile(
            r"^(?P<lead>\s*)(?:#\s*)?(?P<body>list\(APPEND\s+srcs\s+\$\{" + re.escape(var) + r"\}\).*)$"
        )
        patterns[fam] = (glob_re, append_re)

    out = []
    for line in original_text.splitlines():
        replaced = False
        for fam, (glob_re, append_re) in patterns.items():
            m = glob_re.match(line) or append_re.match(line)
            if m:
                lead, body = m.group("lead"), m.group("body")
                if fam in enabled_families:
                    out.append("{}{}".format(lead, body))
                else:
                    out.append("{}# {}".format(lead, body))
                replaced = True
                break
        if not replaced:
            out.append(line)
    return "\n".join(out) + "\n"


def parse_oqsconfig(text):
    """
    Varre o header e separa os defines de habilitação em:
      - groups: nomes que são grupos genéricos de família (OQS_ENABLE_SIG_ML_DSA, ...).
      - schemes: nomes de esquemas específicos (OQS_ENABLE_SIG_ml_dsa_44, ...).
    Distinção: grupos estão em ALL_FAMILY_GROUPS; o resto é esquema específico.
    """
    groups, schemes = set(), set()
    for line in text.splitlines():
        m = ENABLE_LINE_RE.match(line)
        if not m:
            continue
        name = m.group("name")
        if name in ALL_FAMILY_GROUPS:
            groups.add(name)
        else:
            schemes.add(name)
    return groups, schemes


def build_header(original_text, enabled_scheme_names, enabled_group_names):
    """
    Gera o conteúdo do oqsconfig.h com SOMENTE os defines listados habilitados.
    Todo `OQS_ENABLE_SIG_*` (grupo ou esquema) que não estiver nos conjuntos é
    COMENTADO (`// #define X 1`), e não posto em 0.

    IMPORTANTE: o `sig.c` guarda cada esquema com `#ifdef OQS_ENABLE_SIG_<x>`, e
    `#ifdef` é verdadeiro mesmo para `#define X 0` (testa se está definido, não o
    valor). Escrever `0` deixaria o esquema HABILITADO (referência a
    `OQS_SIG_<x>_new` mantida) — exatamente o que fazia os builds saírem idênticos.
    Comentar a linha torna o `#ifdef` falso → o esquema some de verdade.
    Defines não-SIG (versão, undef de instruções etc.) ficam intactos.
    """
    out_lines = []
    enabled = set(enabled_scheme_names) | set(enabled_group_names)
    for line in original_text.splitlines():
        m = ENABLE_LINE_RE.match(line)
        if not m:
            out_lines.append(line)
            continue
        name = m.group("name")
        lead = m.group("lead")
        if name in enabled:
            out_lines.append("{lead}#define {name} 1".format(lead=lead, name=name))
        else:
            out_lines.append("{lead}// #define {name} 1".format(lead=lead, name=name))
    return "\n".join(out_lines) + "\n"


def make_config_header(original_text, scheme):
    """
    Monta o texto do header para uma configuração.
      - scheme is None  -> BASELINE: nenhum esquema específico; todos os grupos de
        família desligados (custo da base comum + firmware, sem nenhum algoritmo).
      - scheme = 'X'    -> baseline + só o esquema X e o grupo da sua família.
    Retorna (texto_header, lista_de_defines_ativados) para log/dry-run.
    """
    _, all_schemes = parse_oqsconfig(original_text)

    if scheme is None:
        enabled_schemes = set()
        enabled_groups = set()
        active = []
    else:
        full = "OQS_ENABLE_SIG_" + scheme
        if full not in all_schemes:
            raise ValueError(
                "Esquema '{}' (define {}) não encontrado no oqsconfig.h. "
                "Disponíveis: {}".format(
                    scheme, full, ", ".join(sorted(s.replace("OQS_ENABLE_SIG_", "") for s in all_schemes))
                )
            )
        group = family_group_for_scheme(scheme)
        enabled_schemes = {full}
        enabled_groups = {group} if group else set()
        active = sorted(enabled_groups) + sorted(enabled_schemes)

    text = build_header(original_text, enabled_schemes, enabled_groups)
    return text, active


# ----------------------------------------------------------------------------
# Parsing da saída do `idf.py size`
# ----------------------------------------------------------------------------

# Linhas do tipo:  ".text size:  123456 bytes" ou "Used static IRAM size: ..."
_SIZE_FIELD_RES = {
    "text": re.compile(r"\.text\s+size:\s*(\d+)", re.IGNORECASE),
    "rodata": re.compile(r"\.rodata\s+size:\s*(\d+)", re.IGNORECASE),
    "data": re.compile(r"\.data\s+size:\s*(\d+)", re.IGNORECASE),
    "bss": re.compile(r"\.bss\s+size:\s*(\d+)", re.IGNORECASE),
}
# Total de Flash: o `idf.py size` moderno imprime "Total image size:" e/ou
# "Flash Code"/"Flash Data". Tentamos várias formas.
_FLASH_TOTAL_RES = [
    re.compile(r"Total image size:\s*(\d+)", re.IGNORECASE),
    re.compile(r"Total sizes:.*?Total image size:\s*(\d+)", re.IGNORECASE | re.DOTALL),
]


def parse_size_text(out):
    """
    Parseia a saída textual do `idf.py size`. Retorna dict com chaves
    text/rodata/data/bss/flash_total (bytes; None se não achou).
    Robusto a variações entre versões do ESP-IDF.
    """
    res = {"text": None, "rodata": None, "data": None, "bss": None, "flash_total": None}
    for key, rx in _SIZE_FIELD_RES.items():
        m = rx.search(out)
        if m:
            res[key] = int(m.group(1))
    for rx in _FLASH_TOTAL_RES:
        m = rx.search(out)
        if m:
            res["flash_total"] = int(m.group(1))
            break
    # Fallback do total de Flash: soma de .text + .rodata + .data se disponível.
    if res["flash_total"] is None:
        partes = [res["text"], res["rodata"], res["data"]]
        if all(p is not None for p in partes):
            res["flash_total"] = sum(partes)
    return res


def parse_size_json(out):
    """
    Tenta parsear a saída JSON do `idf.py size --format json` (versões novas).
    Mapeia campos conhecidos para o nosso schema. Retorna dict ou None se falhar.
    """
    import json

    # A saída pode conter ruído antes/depois do JSON; isola o primeiro objeto.
    start = out.find("{")
    end = out.rfind("}")
    if start == -1 or end == -1 or end <= start:
        return None
    try:
        data = json.loads(out[start : end + 1])
    except (ValueError, TypeError):
        return None

    def pick(*keys):
        for k in keys:
            if k in data and isinstance(data[k], (int, float)):
                return int(data[k])
        return None

    res = {
        "text": pick("text", ".text", "flash_text"),
        "rodata": pick("rodata", ".rodata", "flash_rodata"),
        "data": pick("data", ".data", "dram_data"),
        "bss": pick("bss", ".bss", "dram_bss"),
        "flash_total": pick("total_size", "flash_total", "used_flash", "image_size"),
    }
    if res["flash_total"] is None:
        partes = [res["text"], res["rodata"], res["data"]]
        if all(p is not None for p in partes):
            res["flash_total"] = sum(partes)
    return res


# ----------------------------------------------------------------------------
# Execução do build
# ----------------------------------------------------------------------------

def build_command(idf_dir):
    """Monta o comando shell isolado que exporta o IDF, builda e mede o tamanho."""
    export = os.path.join(idf_dir, "export.sh")
    # `reconfigure` força o CMake a reavaliar PQC_BENCH e o oqsconfig.h alterado.
    return (
        ". {export} && PQC_BENCH=1 idf.py reconfigure build && idf.py size".format(
            export=export
        )
    )


def run_build_and_size(idf_dir, verbose):
    """
    Roda o build + size num subprocess (bash -lc). Retorna (size_dict, raw_output).
    Lança RuntimeError em caso de falha de build.
    """
    cmd = build_command(idf_dir)
    if verbose:
        print("    $ bash -lc '{}'".format(cmd))
    proc = subprocess.run(
        ["bash", "-lc", cmd],
        cwd=PROJECT_ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        universal_newlines=True,
    )
    out = proc.stdout or ""
    if proc.returncode != 0:
        tail = "\n".join(out.splitlines()[-40:])
        raise RuntimeError(
            "Build/size falhou (returncode={}). Últimas linhas:\n{}".format(
                proc.returncode, tail
            )
        )
    sizes = parse_size_json(out) or {}
    if not sizes or sizes.get("flash_total") is None:
        sizes = parse_size_text(out)
    return sizes, out


# ----------------------------------------------------------------------------
# Backup / restore do header (sempre garantido)
# ----------------------------------------------------------------------------

def backup_header():
    """Faz backup do oqsconfig.h original. Retorna o caminho do backup."""
    fd, path = tempfile.mkstemp(prefix="oqsconfig_", suffix=".h.bak", dir=tempfile.gettempdir())
    os.close(fd)
    shutil.copy2(OQSCONFIG_PATH, path)
    return path


def restore_header(backup_path):
    """Restaura o oqsconfig.h a partir do backup.

    IMPORTANTE: usa shutil.copy (NÃO copy2) e força o mtime para AGORA. O copy2
    preservaria o mtime antigo do backup; como o último build isolado deixou os
    .obj com mtime mais novo, o ninja veria o header "mais velho" e NÃO
    recompilaria sig.c → o próximo build linkaria contra um liboqs stale (esquema
    errado habilitado). Bumpar o mtime garante recompilação no build seguinte.
    """
    if backup_path and os.path.exists(backup_path):
        shutil.copy(backup_path, OQSCONFIG_PATH)
        os.utime(OQSCONFIG_PATH, None)


def backup_cmakelists():
    """Faz backup do CMakeLists.txt do liboqs. Retorna o caminho do backup."""
    fd, path = tempfile.mkstemp(prefix="liboqs_CMakeLists_", suffix=".txt.bak", dir=tempfile.gettempdir())
    os.close(fd)
    shutil.copy2(CMAKELISTS_PATH, path)
    return path


def restore_cmakelists(backup_path):
    """Restaura o CMakeLists.txt do liboqs a partir do backup (mtime = agora).

    Mesmo motivo de restore_header: força o mtime para AGORA para que o próximo
    `idf.py reconfigure` reavalie a lista de fontes e não fique com um build stale.
    """
    if backup_path and os.path.exists(backup_path):
        shutil.copy(backup_path, CMAKELISTS_PATH)
        os.utime(CMAKELISTS_PATH, None)


# ----------------------------------------------------------------------------
# Relatório
# ----------------------------------------------------------------------------

def fmt(n):
    """Formata bytes com separador de milhar ('—' se None)."""
    if n is None:
        return "—"
    return "{:,}".format(n).replace(",", ".")


def write_reports(rows, baseline_flash, timestamp):
    """Grava CSV + Markdown em resultados_flash/ e retorna (csv_path, md_path)."""
    os.makedirs(RESULTS_DIR, exist_ok=True)
    csv_path = os.path.join(RESULTS_DIR, "footprint_{}.csv".format(timestamp))
    md_path = os.path.join(RESULTS_DIR, "footprint_{}.md".format(timestamp))

    fields = ["Config", "text", "rodata", "data", "bss", "flash_total", "flash_incremental"]
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(fields)
        for r in rows:
            w.writerow([
                r["config"], r["text"], r["rodata"], r["data"],
                r["bss"], r["flash_total"], r["flash_incremental"],
            ])

    with open(md_path, "w", encoding="utf-8") as f:
        f.write("# Footprint de Flash por esquema PQC (T2)\n\n")
        f.write("Gerado em {}.\n\n".format(timestamp))
        f.write(
            "Custo incremental de Flash de cada **família** PQC isolada, medido via "
            "`idf.py size` sobre builds individuais. O isolamento é feito comentando "
            "os blocos `file(GLOB_RECURSE ...)` das famílias indesejadas no "
            "`components/liboqs/CMakeLists.txt` (o `oqsconfig.h` sozinho não remove "
            "os `.c` do build neste port). Como o escopo do TCC usa um esquema por "
            "família (ML-DSA-44, Falcon-512, SPHINCS+-128F), o incremental abaixo é o "
            "da família do esquema — o glob de família compila todos os modos juntos "
            "(ex.: ml_dsa = 44/65/87), então o valor é um teto para o modo isolado.\n\n"
        )
        f.write("| Config | .text | .rodata | .data | .bss | Flash total | Flash incremental |\n")
        f.write("|---|---:|---:|---:|---:|---:|---:|\n")
        for r in rows:
            f.write("| {} | {} | {} | {} | {} | {} | {} |\n".format(
                r["config"], fmt(r["text"]), fmt(r["rodata"]), fmt(r["data"]),
                fmt(r["bss"]), fmt(r["flash_total"]), fmt(r["flash_incremental"]),
            ))
        f.write("\n")
        f.write(
            "> **Nota sobre código compartilhado:** a liboqs compartilha bastante "
            "código (Keccak/SHA-2/SHA-3 e infraestrutura comum). Esse código é "
            "linkado uma única vez e está contabilizado no **baseline** (build sem "
            "nenhum esquema PQC). A coluna **Flash incremental** = Flash total da "
            "config menos o Flash total do baseline, refletindo apenas o que o "
            "esquema acrescenta (implementação específica + tabelas). Portanto, "
            "**não** some os incrementais e espere o tamanho de uma imagem com "
            "todos os esquemas: a base comum não é duplicada.\n"
        )
        if baseline_flash is not None:
            f.write("\n> Flash total do baseline: **{} bytes**.\n".format(fmt(baseline_flash)))
    return csv_path, md_path


# ----------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------

def parse_args(argv):
    p = argparse.ArgumentParser(
        description="Mede o footprint de Flash incremental por esquema PQC (T2)."
    )
    p.add_argument(
        "--idf-dir",
        default=os.path.expanduser("~/esp/v5.5.1/esp-idf"),
        help="Diretório do ESP-IDF (default: ~/esp/v5.5.1/esp-idf).",
    )
    p.add_argument(
        "--schemes",
        default=",".join(DEFAULT_SCHEMES),
        help="Lista de esquemas separados por vírgula (default: {}).".format(
            ",".join(DEFAULT_SCHEMES)
        ),
    )
    p.add_argument(
        "--keep-going",
        action="store_true",
        help="Continua para o próximo esquema mesmo se um build falhar.",
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Só mostra o plano (defines e comandos); NÃO builda nem edita o header.",
    )
    p.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Imprime os comandos de build executados.",
    )
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv if argv is not None else sys.argv[1:])
    schemes = [s.strip() for s in args.schemes.split(",") if s.strip()]
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")

    if not os.path.exists(OQSCONFIG_PATH):
        print("ERRO: header não encontrado: {}".format(OQSCONFIG_PATH), file=sys.stderr)
        return 2

    if not os.path.exists(CMAKELISTS_PATH):
        print("ERRO: CMakeLists não encontrado: {}".format(CMAKELISTS_PATH), file=sys.stderr)
        return 2

    with open(OQSCONFIG_PATH, "r", encoding="utf-8") as f:
        original_text = f.read()
    with open(CMAKELISTS_PATH, "r", encoding="utf-8") as f:
        original_cmake = f.read()

    # Plano: baseline primeiro, depois cada esquema.
    plan = [("baseline", None)] + [(s, s) for s in schemes]

    print("=" * 70)
    print(" Footprint de Flash por esquema PQC (T2)")
    print("=" * 70)
    print(" Projeto : {}".format(PROJECT_ROOT))
    print(" Header  : {}".format(OQSCONFIG_PATH))
    print(" IDF dir : {}".format(args.idf_dir))
    print(" Esquemas: {}".format(", ".join(schemes)))
    print(" Configs : {}".format(", ".join(name for name, _ in plan)))
    print("=" * 70)

    # --- DRY RUN: só imprime o plano, sem tocar em nada ---
    if args.dry_run:
        print("\n[DRY-RUN] Nenhum build será executado e o header NÃO será alterado.\n")
        for name, scheme in plan:
            _, active = make_config_header(original_text, scheme)
            fam = family_key_for_scheme(scheme)
            print("-" * 70)
            print("Config: {}".format(name))
            if active:
                print("  Defines ligados (=1): {}".format(", ".join(active)))
            else:
                print("  Defines ligados (=1): nenhum (baseline — só base comum)")
            print("  Todos os demais OQS_ENABLE_SIG_* -> COMENTADOS (#ifdef falso)")
            print("  Famílias GLOB ativas no CMakeLists: {}".format(fam if fam else "nenhuma (baseline)"))
            print("  Comando de build:")
            print("    $ cd {}".format(PROJECT_ROOT))
            print("    $ bash -lc '{}'".format(build_command(args.idf_dir)))
        print("-" * 70)
        print("\n[DRY-RUN] Saídas que SERIAM geradas (execução real):")
        print("  {}/footprint_{}.csv".format(RESULTS_DIR, timestamp))
        print("  {}/footprint_{}.md".format(RESULTS_DIR, timestamp))
        print("\n[DRY-RUN] OK — plano validado. Rode sem --dry-run para medir de verdade")
        print("          (exige ESP-IDF exportável e leva minutos por build).")
        return 0

    # --- EXECUÇÃO REAL ---
    if not os.path.isfile(os.path.join(args.idf_dir, "export.sh")):
        print(
            "ERRO: export.sh não encontrado em {} — ESP-IDF instalado? "
            "Use --idf-dir.".format(args.idf_dir),
            file=sys.stderr,
        )
        return 2

    backup_path = backup_header()
    cmake_backup = backup_cmakelists()
    print("\nBackup do header em: {}".format(backup_path))
    print("Backup do CMakeLists em: {}".format(cmake_backup))

    rows = []
    baseline_flash = None
    try:
        for name, scheme in plan:
            print("\n" + "-" * 70)
            print("[{}] preparando header + CMakeLists e buildando...".format(name))
            text, active = make_config_header(original_text, scheme)
            fam = family_key_for_scheme(scheme)
            enabled_families = {fam} if fam else set()
            if active:
                print("  Defines ligados: {}".format(", ".join(active)))
            else:
                print("  Defines ligados: nenhum (baseline)")
            print("  Famílias GLOB ativas: {}".format(fam if fam else "nenhuma (baseline)"))
            with open(OQSCONFIG_PATH, "w", encoding="utf-8") as f:
                f.write(text)
            with open(CMAKELISTS_PATH, "w", encoding="utf-8") as f:
                f.write(build_cmakelists(original_cmake, enabled_families))

            try:
                sizes, _ = run_build_and_size(args.idf_dir, args.verbose)
            except RuntimeError as e:
                print("  FALHA no build [{}]: {}".format(name, e), file=sys.stderr)
                if args.keep_going:
                    rows.append({
                        "config": name, "text": None, "rodata": None,
                        "data": None, "bss": None, "flash_total": None,
                        "flash_incremental": None,
                    })
                    continue
                raise

            flash_total = sizes.get("flash_total")
            if name == "baseline":
                baseline_flash = flash_total
                incremental = 0 if flash_total is not None else None
            else:
                if baseline_flash is not None and flash_total is not None:
                    incremental = flash_total - baseline_flash
                else:
                    incremental = None

            rows.append({
                "config": name,
                "text": sizes.get("text"),
                "rodata": sizes.get("rodata"),
                "data": sizes.get("data"),
                "bss": sizes.get("bss"),
                "flash_total": flash_total,
                "flash_incremental": incremental,
            })
            print("  Flash total: {}  | incremental: {}".format(
                fmt(flash_total), fmt(incremental)
            ))
    finally:
        # GARANTIA: restaura header E CMakeLists originais sempre (erro, Ctrl+C, sucesso).
        restore_header(backup_path)
        restore_cmakelists(cmake_backup)
        print("\nHeader original restaurado de: {}".format(backup_path))
        print("CMakeLists original restaurado de: {}".format(cmake_backup))

    csv_path, md_path = write_reports(rows, baseline_flash, timestamp)

    # Resumo no terminal.
    print("\n" + "=" * 70)
    print(" RESUMO — Footprint de Flash (bytes)")
    print("=" * 70)
    hdr = "{:<28} {:>12} {:>14}".format("Config", "Flash total", "Incremental")
    print(hdr)
    print("-" * len(hdr))
    for r in rows:
        print("{:<28} {:>12} {:>14}".format(
            r["config"], fmt(r["flash_total"]), fmt(r["flash_incremental"])
        ))
    print("=" * 70)
    print("CSV: {}".format(csv_path))
    print("MD : {}".format(md_path))
    print("Nota: código compartilhado (hash) contado no baseline, não nos esquemas.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
