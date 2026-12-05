
# Histórico git e builds das campanhas

O histórico deste repositório e do fork `CaduGomes/liboqs-esp32` foi reorganizado duas vezes:

- em outubro de 2026, commits pequenos foram agrupados por tema, mantendo as datas originais e
  os commits de Gabriel Loli e Matheus Lima sem alteração;
- em dezembro de 2026, antes da publicação, os commits do autor passaram a usar outro e-mail e
  os últimos commits de novembro foram postos em sequência linear. O conteúdo e as datas não
  mudaram, mas os hashes, sim.

Os hashes de build gravados nos logs das campanhas (`Git commit: <hash>-dirty` no cabeçalho de
`*_c6.log`) não existem mais neste histórico. A tabela abaixo dá o commit atual com o mesmo
código.

| Hash nos logs | Campanhas | Commit atual |
|---|---|---|
| `678a6b7-dirty` | runs de teste de 14/06/2026 (`c6_20260614_162921`, `energia_20260614_*`) | `3da2350` |
| `bc16fff-dirty` | linha de base clássica (`energia_20260623_124610`) | `ad17d66` |
| `25d6801-dirty` | campanha principal da tese e do artigo (`energia_20260624_085939`) | `cfc9ed8` |
| `0b5d2fe-dirty` | `energia_20260907_162949valido` (SLH-DSA) | `891604c` |
| `0b83470` | rodada clássica de verificação da pilha (`energia_20261107_171354`) | `3a7ce17` |

O código-fonte de cada commit atual é idêntico ao do build correspondente. Saíram apenas
arquivos que não entram no build: bytecode Python (`__pycache__`) e um guia interno do
codebase. No `891604c` o submódulo liboqs aponta para `2adbe54` em vez de `aacd398` (ver abaixo).

Submódulo `components/liboqs` (fork `liboqs-esp32`, base liboqs 0.15.0 = `97f6b86`):

| Hash antigo | Commit atual | Observação |
|---|---|---|
| `c4d321c`, `aacd398`, `08d6047` | `2adbe54` (port ESP32) | `common.c` e os `merkle.c` das variantes `_avx2` (fora do build) voltam ao upstream; versão em `oqsconfig.h` corrigida para 0.15.0 |
| `050a6af`, `e6c7539`, `bd7619b` | `99ea014` (MAYO, SNOVA e UOV) | árvore idêntica a `e6c7539` e `bd7619b`; `050a6af` ainda compilava MAYO-3/5, desabilitados em `oqsconfig.h` |

A campanha principal (`25d6801-dirty`) e a linha de base clássica usaram a liboqs 0.15.0 sem
alterações (`97f6b86`), que não muda com a reorganização.
