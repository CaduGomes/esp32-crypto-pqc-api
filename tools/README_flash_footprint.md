# flash_footprint.py — Footprint de Flash por esquema PQC (T2)

Fecha o item **T2** do plano: consolidar o **custo incremental de Flash** de cada
esquema PQC isoladamente.

## Por que existe

O firmware de benchmark compila **todos** os esquemas PQC numa imagem única.
Logo, o `idf.py size` agregado não diz quanto de Flash **cada esquema** custa
sozinho. Este script compila o firmware várias vezes — uma vez por esquema, mais
um build **baseline** sem nenhum esquema — e calcula:

```
Flash_incremental(esquema) = Flash_total(baseline + esquema) − Flash_total(baseline)
```

## Caveat importante: código compartilhado fica no baseline

A liboqs compartilha bastante código (**Keccak / SHA-2 / SHA-3** e
infraestrutura comum). Esse código é linkado **uma única vez** e fica
contabilizado no **baseline** — **não** é atribuído a nenhum esquema. Assim, o
"incremental" reflete só o que o esquema **acrescenta** (implementação específica
+ tabelas).

Consequência prática: **não** some os incrementais e espere o tamanho de uma
imagem com todos os esquemas — a base comum não é duplicada.

## Como funciona

Para cada configuração (baseline e cada esquema), o script:

1. Reescreve `components/liboqs/include/oqs/oqsconfig.h`, ligando (`=1`) só os
   `#define OQS_ENABLE_SIG_<nome>` da config e o grupo de família correspondente
   (`OQS_ENABLE_SIG_ML_DSA` / `_FALCON` / `_SPHINCS` / `_SLH_DSA`); todos os
   demais `OQS_ENABLE_SIG_*` vão a `=0`. O **baseline** desliga todos os esquemas.
2. Roda, num subprocess isolado:
   ```
   bash -lc '. <idf>/export.sh && PQC_BENCH=1 idf.py reconfigure build && idf.py size'
   ```
   (`reconfigure` força o CMake a reavaliar `PQC_BENCH` e o header alterado.)
3. Parseia a saída do `idf.py size` (`.text` / `.rodata` / `.data` / `.bss` +
   total de Flash). Tenta JSON (`--format json`) e cai para o texto se preciso.

O header original é **sempre** restaurado de um backup no final (`try/finally`),
inclusive em erro ou Ctrl+C.

## Pré-requisitos (execução real)

- **ESP-IDF v5.5.1** instalado e exportável (default `~/esp/v5.5.1/esp-idf`; use
  `--idf-dir` para outro caminho). O script faz `. <idf>/export.sh` por build.
- **`WOLFSSL_ROOT`** apontando para o source tree do wolfSSL (ver README.md),
  necessário para o firmware compilar.
- Toolchain do ESP-IDF funcional. **Cada build leva minutos**; a matriz
  (baseline + 3 esquemas = 4 builds) pode levar bastante tempo.

## Uso

Validar o plano **sem buildar nem editar nada** (recomendado primeiro):

```bash
python3 tools/flash_footprint.py --dry-run
```

Execução real (escopo curado Nível 1 por padrão):

```bash
python3 tools/flash_footprint.py
```

Opções:

```bash
python3 tools/flash_footprint.py \
  --idf-dir ~/esp/v5.5.1/esp-idf \
  --schemes ml_dsa_44,falcon_512,sphincs_sha2_128f_simple \
  --keep-going \
  --verbose
```

- `--idf-dir` — diretório do ESP-IDF (default `~/esp/v5.5.1/esp-idf`).
- `--schemes` — esquemas separados por vírgula (nomes curtos, sem o prefixo
  `OQS_ENABLE_SIG_`). Default: `ml_dsa_44,falcon_512,sphincs_sha2_128f_simple`.
- `--keep-going` — segue para o próximo esquema mesmo se um build falhar.
- `--dry-run` — só imprime o plano (defines + comandos); **não** builda nem
  toca no header.
- `-v/--verbose` — imprime o comando de build de cada config.

## Saídas

Gravadas em `resultados_flash/` (criado se não existir):

- `footprint_<timestamp>.csv` — colunas
  `Config,text,rodata,data,bss,flash_total,flash_incremental`.
- `footprint_<timestamp>.md` — tabela legível com a nota do caveat.

## Exemplo de saída (resumo no terminal)

```
======================================================================
 RESUMO — Footprint de Flash (bytes)
======================================================================
Config                        Flash total    Incremental
--------------------------------------------------------
baseline                          812.345              0
ml_dsa_44                         863.110         50.765
falcon_512                        841.902         29.557
sphincs_sha2_128f_simple          835.480         23.135
======================================================================
CSV: .../resultados_flash/footprint_20260622_231500.csv
MD : .../resultados_flash/footprint_20260622_231500.md
Nota: código compartilhado (hash) contado no baseline, não nos esquemas.
```

> Os números acima são **ilustrativos** — os reais dependem do build no seu
> ambiente.
