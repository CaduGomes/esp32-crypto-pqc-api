# Rodada clássica para confirmar a pilha

Autorizada pelo autor em 07/11/2026 como exceção única à decisão de 05/10/2026 (sem novas coletas).

**Concluída em 07/11/2026:** `resultados_energia/energia_20261107_171354`. Não repetir. O branch citado abaixo já foi incorporado ao `main`.

**Objetivo:** medir diretamente a pilha de RSA-2048, ECDSA P-256 e Ed25519. A campanha de
23/06 (`energia_20260623_124610`) não tem o auto-teste `##CALIB##`, e o artigo e o TCC dividem a
pilha dela por 4 por inferência.

**Escopo:** só esta rodada. Ela dura cerca de 3 minutos, mais a compilação e a gravação.
Não rodar outras campanhas nem alterar os números de tempo e energia.

## Pré-requisitos

- ESP-IDF v5.5.1 em `~/esp/v5.5.1/esp-idf` (ou `IDF_DIR=...`) e `pyserial` no `python3`.
- ESP32-C6 na porta `/dev/ttyACM0` e o logger INA226 na `/dev/ttyACM1` (ou `PORT_C6=...` e `PORT_INA=...`).
- Módulo alimentado como nas campanhas anteriores (jumper J5 e INA226 em série).

## Passos

```bash
git fetch origin
git checkout rodada-pilha-classica
git submodule update --init
ls /dev/ttyACM*

make report                      # compila, grava, captura e gera o relatório
python3 verifica_pilha_classica.py
```

Sem o logger INA226, a pilha pode ser medida só com o C6. Nesse caso, faça o hard reset quando
o terminal pedir:

```bash
make bench
python3 verifica_pilha_classica.py
```

O `make` usa o firmware clássico (`main.cpp`) quando `PQC_BENCH` não está definido no ambiente.

## Como ler o resultado

`verifica_pilha_classica.py` exige `##CALIB## RESULTADO=OK`, uma única execução de `app_main` e a
mensagem `BENCHMARK FINALIZADO`.

| Saída | Razão mediana novo/23/06 | Significado |
|---|---|---|
| CONFIRMA | até 0,40 | A divisão por 4 está certa |
| REFUTA | a partir de 0,70 | Os valores de 23/06 não estavam inflados, e a tabela precisa mudar |
| INCONCLUSIVO | entre as duas | Investigar antes de usar |
| RODADA INVÁLIDA | não calculada | Corrigir o problema indicado e rodar de novo |

## Depois de rodar

Os resultados são ignorados pelo `.gitignore`, então precisam de `git add -f`. Troque `<ts>`
pelo carimbo da rodada:

```bash
git add -f resultados_energia/energia_<ts>_*      # ou resultados_c6/c6_<ts>.*
git commit -m "Rodada clássica com auto-teste da pilha"
git push
```

Não alterar `tab:memory`, o artigo ou o TCC nesta etapa. Essas mudanças são feitas depois de o
autor ver o resultado, começando pelo `NUMEROS_CANONICOS.md` e pelo `INVENTARIO_DADOS.md`.
