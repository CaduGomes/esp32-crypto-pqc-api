# Plano de melhorias — esp32-crypto-pqc-api

> Gerado em 2026-06-16. Objetivo: fechar os bloqueios de dados experimentais do TCC
> ("Análise Experimental de Algoritmos de Assinatura Digital Pós-Quântica em Dispositivos
> IoT Restritos") que hoje só existem como ressalvas honestas no texto, e elevar a
> reprodutibilidade do testbed. Cada item referencia o `PENDENCIAS.md` da tese
> (`../ufscthesisx/PENDENCIAS.md`).
>
> Convenção de prioridade: **P0** = bloqueia afirmação da tese / remove ressalva;
> **P1** = fortalece muito a defesa; **P2** = qualidade/reprodutibilidade.
> Esforço em escala grosseira (h = horas de trabalho; runtime separado quando relevante).

---

## P0 — Fecham bloqueios diretos do TCC

### 1. Corrigir a medição de stack high-water mark
- **Pendência da tese:** Seção 4 / 6.2-P2 (`tab:memoria_n1` registra `0` para stack em todas as operações).
- **Causa-raiz (verificada):** `main/main.cpp:63-93` e `bench_pqc.cpp` calculam
  `stack_used = (hwm_before - hwm_after) * 4`. Mas `uxTaskGetStackHighWaterMark(NULL)`
  retorna o **mínimo de espaço livre acumulado desde a criação da task** (monotônico,
  só decresce). Se o pico de pilha já ocorreu antes da operação (no `setup`/init),
  `before == after` e a diferença dá **zero**. Não é ausência de uso de pilha — é
  medição conceitualmente errada.
- **Solução proposta:** medir cada operação dentro de uma **task dedicada recém-criada**
  com tamanho de pilha conhecido (`xTaskCreate` com `usStackDepth` fixo), executar só
  aquela operação, e ao final ler `stack_used = usStackDepth - uxTaskGetStackHighWaterMark(NULL)`.
  Como a task nasce limpa, o HWM passa a refletir o pico **daquela** operação.
  Alternativa de menor esforço: registrar o **valor absoluto** do HWM ao fim de cada
  operação (em vez da diferença) e reportar `stack_total - hwm` — captura o pior caso
  acumulado, suficiente para o "cabe/não cabe", embora menos granular por operação.
- **Esforço:** ~4–8 h de código + 1 reflash + recoleta (`make pqc-bench`, minutos).
- **Critério de aceite:** coluna de stack > 0 e plausível por esquema (esperado: Falcon
  alto por emulação de ponto flutuante); valores estáveis entre repetições.
- **Impacto:** remove a restrição "no eixo de *heap*" do Cap. 4 §5.2 e fecha a coluna de
  stack de `tab:memoria_n1`.

### 2. Medir o baseline clássico (ECDSA/EdDSA) no próprio testbed
- **Pendência da tese:** Seção 4 / 6.2-P1 (`tab:comparativo` hoje traz **faixas**
  transcritas de Lima 2025, sem energia e sem tamanho de mensagem comparável).
- **Oportunidade (verificada):** o firmware clássico **já implementa** ECDSA P-256
  (mbedtls/wolfssl/micro-ecc) e EdDSA Ed25519 (wolfssl) — `main/main.cpp:186,205,218,225`.
  Não é preciso transcrever de Lima: dá para gerar **dados próprios no mesmo SoC, mesma
  bancada, mesmos 9 tamanhos de mensagem e mesma metodologia de energia** que os esquemas
  PQC. Isso troca "faixas de terceiro" por medição própria diretamente comparável — ganho
  metodológico grande e defensável em banca.
- **Solução proposta:** rodar `make pqc-report` equivalente para o firmware clássico
  (flashar `main.cpp`, capturar tempo/memória **e** energia via `bench_energia.py`).
  Curar `test_configs[]` para o subconjunto da tese (ECDSA P-256-SHA256, Ed25519,
  RSA-2048-SHA256), evitando o leque completo (P-521/brainpool/448) por tempo.
- **Esforço:** ~2–3 h (curar configs + alvo de Makefile para energia no clássico) + runtime
  de coleta (minutos; clássico é rápido).
- **Critério de aceite:** CSV com tempo (Sign/Verify por tamanho), heap e **energia (mWh)**
  de ECDSA P-256 e Ed25519 no mesmo testbed; `tab:comparativo` preenchida com valor pontual
  por tamanho de 8192 B (alinhado às demais), substituindo as faixas de Lima.
- **Impacto:** elimina a ressalva de comparabilidade da `tab:comparativo` e permite uma
  coluna de energia no comparativo clássico×PQC.

### 3. Elevar N e reportar dispersão (apenas operações instáveis)
- **Pendência da tese:** 6.2-P3 (a §3.5 promete dispersão; com N=10 percentis de cauda
  não se sustentam).
- **Evidência (verificada):** `resultados_c6/stats_resumo.csv` — **Falcon-512 KeyGen com
  CV = 60,3%** (N=10; varia de ~5,1 s a ~55 s por causa da rejeição/reamostragem). Já o
  Sign do Falcon tem CV 0,1%. ML-DSA Sign também varia (rejeição). Hoje p95/p99 = máximo
  observado, não percentil populacional.
- **Solução proposta:** parametrizar N **por operação** (hoje `NUM_KEY_GENERATIONS`/
  `NUM_SIGN_TESTS`/`NUM_VERIFY_TESTS` são globais — `main.cpp:32-34`, `bench_pqc.cpp`).
  Subir para **N≥100 só onde o CV é alto** (Falcon KeyGen, ML-DSA Sign); manter N=10 nas
  operações determinísticas (não vale o runtime). Adicionar **desvio padrão e IC 95%** à
  saída de `analyze_pqc_stats.py` e às tabelas do Cap. 4.
- **Esforço:** ~3–4 h de código. **Runtime relevante:** Falcon KeyGen ~22 s/exec → N=100 ≈
  37 min só dessa operação; planejar a coleta (rodar à parte, à noite).
- **Critério de aceite:** colunas SD e IC95 nas tabelas de tempo; p95/p99 do Falcon KeyGen
  e ML-DSA Sign sobre N≥100; manter min–max onde N permanecer baixo.
- **Impacto:** entrega a dispersão prometida na §3.5 e robustece os percentis de cauda.

---

## P1 — Fortalecem a defesa

### 4. Consolidar footprint de Flash por esquema
- **Pendência da tese:** Seção 4 / 6.2-P2 (Flash não atribuído por esquema).
- **Causa (verificada):** firmware compilado em **imagem única** com todos os esquemas
  (`partitions.csv` factory 1344K; `CryptoAPI.bin` ~1,05 MB) — sem rodada por componente,
  e a `liboqs` compartilha código (Keccak/SHA) não atribuível a um único algoritmo.
- **Solução proposta:** matriz de build isolando um esquema por vez (env var/flag de
  compilação que habilite só ML-DSA, só Falcon, só SPHINCS+), comparando o tamanho do
  `.bin`/`idf.py size-components` entre builds. Script que extraia o delta e gere uma
  linha por esquema (com nota explícita sobre o custo do hash compartilhado, contado uma vez).
- **Esforço:** ~4–6 h (flags de build condicional + script de diff de tamanho).
- **Critério de aceite:** tabela KB-em-Flash por esquema, com a base de código comum
  isolada e documentada; sem números inventados.
- **Impacto:** completa `tab:memoria_n1` no eixo de Flash.

### 5. Geração automática de figuras a partir dos CSVs
- **Pendência da tese:** 6.3 (hoje só há tabelas; gráficos log de tempo/energia são opcionais).
- **Solução proposta:** script (matplotlib) que lê `resultados_c6/stats_resumo.csv` e
  `resultados_energia/*_resultado.csv` e gera: (a) tempo Sign/Verify/KeyGen em escala log
  por esquema; (b) energia por operação; (c) tamanho de assinatura×chave. Saída em PDF/PGF
  para incluir direto no LaTeX (`pictures/`).
- **Esforço:** ~3–4 h.
- **Critério de aceite:** figuras reprodutíveis por um comando; legendas declarando N e
  tamanho de mensagem.

---

## P2 — Reprodutibilidade e qualidade do testbed

### 6. Pipeline reprodutível e geração das tabelas LaTeX
- **Motivação:** hoje a ponte dados→tese é manual (transcrição de números do relatório para
  o `.tex`), fonte de erro e retrabalho.
- **Solução proposta:** um alvo (`make tese-tabelas`) que rode a análise e emita os corpos
  das tabelas do Cap. 4 já em LaTeX (booktabs), com N, tamanho de mensagem e unidades nas
  legendas; fixar versões (`liboqs`, ESP-IDF — já em `dependencies.lock`/`sdkconfig`) e
  registrar o commit/seed de cada coleta no cabeçalho do CSV.
- **Esforço:** ~4–6 h.
- **Critério de aceite:** copiar-colar do output para o `.tex` sem edição manual de números.

### 7. Melhorar a sincronização DUT↔datalogger na medição de energia
- **Estado atual (verificado):** sincronização por **relógio do host** — `bench_energia.py`
  carimba cada linha serial com `time.time()` e delimita a janela de potência pelos
  marcadores textuais `##PROGRESS##`/`##KEYGEN##`. INA226 a ~28 Hz (16 médias × 1100 µs),
  shunt 0,1 Ω (`calibrate.ino:96-99`). Não há trigger físico.
- **Risco:** jitter do USB/serial pode deslocar a janela de integração de energia em dezenas
  de ms — tolerável para operações de centenas de ms (PQC), mas relevante para as operações
  clássicas rápidas (ECDSA/EdDSA na casa de ~15–80 ms) que serão medidas no item 2.
- **Solução proposta (opcional):** marcar início/fim de cada operação por **GPIO** do C6 lido
  pelo datalogger (borda física), eliminando o jitter de software; ou elevar a taxa do INA226
  para as operações curtas. Documentar a incerteza temporal residual no Cap. 3.
- **Esforço:** ~6–10 h (firmware dos dois lados + fiação).
- **Critério de aceite:** janela de energia das operações clássicas com incerteza temporal
  documentada e < 5% do tempo da operação.

---

## Sequência sugerida de execução

1. **Item 1 (stack)** e **item 2 (baseline próprio)** — maior retorno por hora; um reflash
   resolve os dois maiores bloqueios (P1 e parte do P2 da tese). Item 7 só é necessário se a
   energia clássica do item 2 exigir precisão de borda.
2. **Item 3 (N≥100)** — planejar a coleta longa do Falcon KeyGen em janela ociosa.
3. **Item 4 (Flash)** — independente, pode rodar em paralelo (só build, sem hardware).
4. **Itens 5–6 (figuras/automação)** — depois que os dados finais existirem.
5. **Item 7** — somente se a incerteza temporal comprometer a energia das operações curtas.

> Regra que vale para todos: nenhum número entra na tese sem coleta verificável. Onde o dado
> não existir, manter a ressalva honesta em vez de estimar.
