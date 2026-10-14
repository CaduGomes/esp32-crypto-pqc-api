# Histórico git e builds das campanhas

Em outubro de 2026 o histórico deste repositório e do fork `CaduGomes/liboqs-esp32` foi
reorganizado: commits pequenos foram agrupados por tema, mantendo as datas originais e os commits de Gabriel Loli e Matheus Lima sem alteração. Os hashes
de build gravados nos logs das campanhas (`Git commit: <hash>-dirty` no cabeçalho de `*_c6.log`)
não existem mais neste histórico; a tabela abaixo dá o commit atual com o mesmo código.

| Hash nos logs | Campanhas | Commit atual |
|---|---|---|
| `678a6b7-dirty` | runs de teste de 14/06/2026 (`c6_20260614_162921`, `energia_20260614_*`) | `e2cd07e` |
| `bc16fff-dirty` | linha de base clássica (`energia_20260623_124610`) | `3f0c35c` |
| `25d6801-dirty` | campanha principal da tese e do artigo (`energia_20260624_085939`) | `fc17932` |
| `0b5d2fe-dirty` | `energia_20260907_162949valido` (SLH-DSA) | `62d1c93` |

O código-fonte de cada commit atual é idêntico ao do build correspondente. Saíram apenas
arquivos que não entram no build: bytecode Python (`__pycache__`) e um guia interno do
codebase. No `62d1c93` o submódulo liboqs aponta para `08d6047` em vez de `aacd398` (ver abaixo).

Submódulo `components/liboqs` (fork `liboqs-esp32`, base liboqs 0.15.0 = `97f6b86`):

| Hash antigo | Commit atual | Observação |
|---|---|---|
| `c4d321c`, `aacd398` | `08d6047` (port ESP32) | `common.c` e os `merkle.c` das variantes `_avx2` (fora do build) voltam ao upstream; versão em `oqsconfig.h` corrigida para 0.15.0 |
| `050a6af`, `e6c7539` | `bd7619b` (MAYO, SNOVA e UOV) | árvore idêntica a `e6c7539`; `050a6af` ainda compilava MAYO-3/5, desabilitados em `oqsconfig.h` |

A campanha principal (`25d6801-dirty`) e a linha de base clássica usaram a liboqs 0.15.0 sem
alterações (`97f6b86`), que não muda com a reorganização.
