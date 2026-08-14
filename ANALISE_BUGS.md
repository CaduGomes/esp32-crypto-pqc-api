# Análise de bugs e inconsistências — 01/07/2026

Auditoria do firmware (`main/`, `components/CryptoAPI/`), do build (`Makefile`, `main/CMakeLists.txt`)
e dos scripts Python de captura/análise. Ordenado por severidade. Cada item traz o local exato,
o impacto e a correção proposta.

**Prioridade sugerida:** itens 1–3 primeiro (só Python, mexem nos números do relatório final e
**não exigem re-coleta** — basta reprocessar os CSVs existentes). Item 4 exige re-coleta se for
corrigido (muda o firmware). Itens 6–9 são robustez. 10+ são documentação/higiene.

---

## Bugs que afetam os resultados da tese

### 1. `gerar_relatorio.py` reporta Sign/Verify só do tamanho 8192 B, não o agregado

**Local:** `gerar_relatorio.py:91` (`by_cfg[s["config"]][s["operation"]] = s`)

**Problema:** `aggregate()` (importado de `analyze_pqc_stats.py`) retorna um grupo por
*(config, operação, tamanho)*, ordenado por tamanho crescente. O dicionário `by_cfg` guarda
apenas o **último** grupo de cada operação — ou seja, o de 8192 B. A tabela
"Tempo méd/p95/p99" por operação e o sumário de energia do relatório final
(artefato do `make pqc-report`) refletem só mensagens de 8192 B, apresentados como
consolidado. Inconsistente com `analyze_energia.py`, que agrega todos os tamanhos —
os dois outputs dão números diferentes para a "mesma" métrica E = P × t.

**Correção:** decidir a semântica e implementá-la explicitamente. Duas opções:

- *(a) Agregar todos os tamanhos por operação* (compatível com `analyze_energia.py`):
  em vez de guardar o último grupo, juntar as amostras brutas por operação antes de
  calcular estatísticas. Ex.: reagrupar a partir de `load_rows()`:

  ```python
  # substituir o "agrupa stats por config" por agregação por (config, op)
  raw = load_rows([f"{base}_c6.csv"])
  by_cfg_op = defaultdict(list)
  for r in raw:
      if r["time_us"] > 0:
          by_cfg_op[(r["config"], r["operation"])].append(r)
  # e calcular mean/p95/p99/heap/stack sobre a lista completa de cada (config, op)
  ```

  Atenção: isso herda o viés de composição do item 2 — o ideal é combinar com a
  correção de lá (ponderar por tamanho ou excluir a cauda do agregado).

- *(b) Uma linha por tamanho no relatório*: manter os grupos e emitir uma linha de
  tabela por (op, tamanho), deixando claro o que cada número representa.

Qualquer que seja a escolha, documentar no cabeçalho do relatório o que "Tempo méd" significa.

---

### 2. Viés de composição na energia do Sign (`analyze_energia.py`)

**Local:** `analyze_energia.py:63-74` (`load_c6_times`) e `147-152` (`e_op`)

**Problema:** `load_c6_times` junta todas as amostras por *(config, op)* ignorando a coluna
`Type` e o tamanho. Com o desenho estratificado, o Sign do ML-DSA tem ~1000 amostras da
cauda (`TailFixed256`, 256 B) + 900 do sweep, enquanto o Falcon tem 30×9 uniformes nos 9
tamanhos. A "média de Sign" do ML-DSA fica dominada por 256 B; a do Falcon inclui 8192 B.
**E_sign não é comparável entre esquemas.** (Antes do desenho estratificado o N era igual em
todo tamanho e isso era neutro; hoje é viés real.)

**Correção:** ler também `Type` e `StringSize` e tornar a agregação justa:

```python
def load_c6_times(path):
    """{(config, op): [time_us]} — só Type=Full, média ponderada por tamanho."""
    per_size = defaultdict(lambda: defaultdict(list))  # (cfg,op) -> size -> [t]
    with open(path, newline="") as fh:
        for d in csv.DictReader(fh):
            try:
                t = int(d["Time_us"])
            except (ValueError, KeyError):
                continue
            if t <= 0 or d.get("Type") == "TailFixed256":   # exclui bloco de cauda
                continue
            per_size[(d["Config"], d["Operation"])][int(d["StringSize"])].append(t)
    times = {}
    for key, sizes in per_size.items():
        # média das médias por tamanho → cada tamanho pesa igual,
        # independente do N estratificado
        times[key] = [statistics.fmean(v) for v in sizes.values()]
    return times
```

O bloco de cauda continua disponível para p95/p99 no `analyze_pqc_stats.py`; para energia
ele só distorce. Alternativa mínima: apenas filtrar `Type == "TailFixed256"` (resolve o pior
do viés; o sweep continua com N igual por tamanho dentro de cada esquema).

---

### 3. `analyze_pqc_stats.py` ignora a coluna `Type` (contradiz o firmware)

**Local:** `analyze_pqc_stats.py:76-80` (`aggregate`) vs comentário em `main/bench_pqc.cpp:513-516`

**Problema:** o comentário do bloco de cauda diz que "o marcador na coluna Type permite ao
`analise_estatistica.py` separar este bloco do sweep" — esse script **não existe** (o real é
`analyze_pqc_stats.py`), e ele agrupa só por *(config, op, size)*: o grupo Sign@256B mistura
100 amostras `Full` + 1000 `TailFixed256` (n=1100 vs n=100 dos demais tamanhos). Para p95/p99
em 256 B tanto faz (mesma distribuição), mas qualquer regressão média×tamanho ou comparação
entre tamanhos sai desbalanceada sem aviso.

**Correção:**

1. Incluir `Type` no parse e na chave de agrupamento:

   ```python
   # em load_rows(): adicionar ao dict
   "type": fields[3],

   # em aggregate(): agrupar e reportar por Type
   groups[(r["config"], r["operation"], r["string_size"], r["type"])].append(r)
   ```

2. Adicionar a coluna `Type` no CSV de saída e na tabela impressa.
3. Corrigir o comentário em `bench_pqc.cpp:515` para citar `analyze_pqc_stats.py`.

---

### 4. Logs UART dentro da janela cronometrada de KeyGen (viés desigual entre backends)

**Local:** a janela medida de KeyGen é `init()` + `gen_keys()` (`main/bench_pqc.cpp:449-452`,
`main/main.cpp:359-370`). Dentro dela:

- `components/CryptoAPI/src/LiboqsModule.cpp:226` — `ESP_LOGI("Initialized liboqs with %s")`
  em **toda** iteração de KeyGen PQC (~50 chars @115200 ≈ 4–5 ms bloqueantes);
- `WolfsslModule.cpp:80,128,149` — loga em `init` **e** em `gen_keys`/`gen_rsa_keys`;
- `MicroeccModule.cpp:27,62` — idem;
- `MbedtlsModule` — não loga nada em init/keygen.

**Problema:** overhead sistemático de ~5–10 ms embutido no KeyGen, **diferente por
biblioteca**. Para Falcon (segundos) é ruído; para ECDSA P-256 com acelerador de HW
(keygen de poucos ms) o log pode ser da ordem da própria operação — distorce exatamente o
baseline clássico usado no confronto PQC × clássico.

**Correção:** remover/comentar os `ESP_LOGI` informativos de `init`/`gen_keys` dos 3 módulos
(ou rebaixar para `ESP_LOGD`, que não compila no nível default). Especificamente:

- `LiboqsModule.cpp:226` → comentar ou `ESP_LOGD`;
- `WolfsslModule.cpp:80,128,149` → idem;
- `MicroeccModule.cpp:27,62` → idem.

**Atenção:** muda o firmware ⇒ os tempos de KeyGen de coletas novas ficarão menores que os
antigos (especialmente clássico). Re-coletar o baseline clássico após a mudança e registrar
na tese que os dados anteriores continham esse overhead. Alternativa sem re-coleta: manter
os dados e documentar o viés (constante aditiva de ~5 ms/log por iteração).

---

### 5. Mediana errada no relatório clássico

**Local:** `main/main.cpp:459-486` (`calculate_stats`)

**Problema (3 defeitos):**
1. `stats.median = values[count / 2]` sobre array **não ordenado** — retorna a amostra do
   meio na ordem cronológica, não a mediana;
2. `variance_sum / count` trunca em inteiro **antes** do `sqrt`;
3. usa desvio populacional (÷n) enquanto `analyze_pqc_stats.py` usa amostral (÷n−1) —
   inconsistência entre relatórios.

**Correção:**

```cpp
#include <algorithm>  // std::sort

TimeStats calculate_stats(int64_t* values, int count) {
    TimeStats stats = {0};
    if (count == 0) return stats;

    // ordena uma cópia para min/max/mediana
    std::sort(values, values + count);   // ou copiar antes, se a ordem importar
    stats.min = values[0];
    stats.max = values[count - 1];
    stats.median = (count % 2) ? values[count / 2]
                               : (values[count / 2 - 1] + values[count / 2]) / 2;

    int64_t sum = 0;
    for (int i = 0; i < count; i++) sum += values[i];
    stats.avg = sum / count;

    double variance_sum = 0.0;
    for (int i = 0; i < count; i++) {
        double diff = (double)(values[i] - stats.avg);
        variance_sum += diff * diff;
    }
    // desvio amostral (n-1), alinhado ao analyze_pqc_stats.py
    stats.std_dev = (count > 1)
        ? (int64_t)sqrt(variance_sum / (count - 1)) : 0;
    return stats;
}
```

Obs.: como o CSV bruto vai para o `analyze_pqc_stats.py`, este bug afeta só o resumo
impresso no log do clássico — mas é o tipo de número que acaba citado na tese.

---

## Bugs latentes / robustez

### 6. `CryptoApiCommons::read_file` dá `free()` em buffer que não é dele

**Local:** `components/CryptoAPI/src/CryptoApiCommons.cpp:166`

**Problema:** em leitura parcial, faz `free(buffer)` no buffer do *caller* — que pode ser
stack ou continuar em uso depois (use-after-free/crash). Latente hoje (LittleFS desativado),
mas é uma mina para quem reativar o I/O de arquivos.

**Correção:** remover o `free` e sinalizar o erro:

```cpp
if (read_size != buffer_size)
{
    ESP_LOGE(TAG, "Failed to read entire file: %s (%zu de %zu bytes)",
             file_path, read_size, buffer_size);
    return;   // dono do buffer decide o que fazer
}
```

(Idealmente mudar a assinatura para retornar `int`/`esp_err_t`; hoje é `void` e o caller
não fica sabendo da falha.)

---

### 7. `LiboqsModule::gen_keys` sem checagem de malloc

**Local:** `components/CryptoAPI/src/LiboqsModule.cpp:253-256`

**Problema:** `public_key`/`secret_key` são alocados sem verificar NULL antes de
`OQS_SIG_keypair` escrever neles. Sob pressão de heap (ML-DSA-87), é crash em vez de erro
tratado. Além disso, se `OQS_SIG_keypair` falhar, as chaves ficam alocadas com **lixo** —
um Sign posterior "funciona" e produz assinatura inválida silenciosamente.

**Correção:**

```cpp
int LiboqsModule::gen_keys()
{
    if (!sig_ctx) return -1;

    if (public_key) { free(public_key); public_key = nullptr; }
    if (secret_key) { free(secret_key); secret_key = nullptr; }

    public_key = (unsigned char *)malloc(sig_ctx->length_public_key);
    secret_key = (unsigned char *)malloc(sig_ctx->length_secret_key);
    if (!public_key || !secret_key) {
        ESP_LOGE(TAG, "Sem heap para chaves (pub=%zu sec=%zu)",
                 sig_ctx->length_public_key, sig_ctx->length_secret_key);
        goto fail;
    }

    if (OQS_SIG_keypair(sig_ctx, public_key, secret_key) != OQS_SUCCESS) {
        ESP_LOGE(TAG, "OQS_SIG_keypair failed");
        goto fail;
    }
    return 0;

fail:
    if (public_key) { free(public_key); public_key = nullptr; }
    if (secret_key) { free(secret_key); secret_key = nullptr; }
    return -1;
}
```

(Zerar os ponteiros na falha também conserta o "Sign com chave-lixo": `sign()` já checa
`!secret_key` e passa a recusar.)

---

### 8. `bench_energia.py` trava para sempre se uma porta cair

**Local:** `bench_energia.py:56-104` (threads leitoras) e `147-149` (loop principal)

**Problema:** as threads morrem em silêncio na primeira exceção de serial (foi exatamente o
dropout do INA de ~36 s já observado na bancada) e nada seta `done`/`bench_done` — o loop
principal fica em `sleep(0.5)` infinito e uma captura de horas se perde sem aviso.
O `capture_c6.py` tem `_reconnect()`; o `bench_energia.py`, que roda as coletas longas, não
tem nem detecção de thread morta.

**Correção mínima** (detectar e abortar com mensagem clara):

```python
try:
    while not bench_done.is_set() and not done.is_set():
        time.sleep(0.5)
        if not t_c6.is_alive():
            print("ERRO: leitor do C6 morreu (porta caiu?). Abortando.")
            done.set()
        if not t_ina.is_alive() and not bench_done.is_set():
            print("AVISO: leitor do INA morreu — potência incompleta a partir de agora.")
            # opcional: tentar reabrir a porta e relançar a thread
```

**Correção completa:** envolver o `readline()` de cada thread em try/except que tenta
reabrir a porta (mesma lógica do `_reconnect()` do `capture_c6.py`, ~10 tentativas de 1 s),
gravando um marcador `dropout`/`reconnect` no `_marks.csv` para a análise saber que houve
buraco na série de potência.

---

### 9. Falha no último KeyGen deixa contexto inválido no bench PQC

**Local:** `main/bench_pqc.cpp:444-459`

**Problema:** se a última iteração de KeyGen falhar (`continue`), o código segue para
`get_signature_size()`/Sign/Verify com contexto podre — com o item 7 corrigido, `sign()`
passa a falhar limpo, mas o config inteiro ainda roda 900+ iterações fadadas ao erro.

**Correção:** garantir um contexto válido antes da fase de Sign/Verify:

```cpp
// após o laço de KeyGen:
size_t sig_size = (size_t)crypto_api.get_signature_size();
if (sig_size == 0) {
    ESP_LOGE(TAG, "Contexto invalido apos KeyGen — pulando %s", config->name);
    crypto_api.close();
    print_config_summary(config, plan, &kg, &sg, &vf);
    return;
}
```

(`get_signature_size()` retorna 0 quando `sig_ctx == nullptr`, então serve de sentinela.)

---

## Inconsistências de documentação / build

### 10. `PQC_N` está morto no Makefile

**Local:** `Makefile:7,80,103,109`

**Problema:** `PQC_N ?= 10` é definido, passado ao build e documentado
("N customizável: make pqc-bench PQC_N=20"), mas **nada consome** `PQC_N` desde o desenho
estratificado — o CMake só trata `N_DETERMINISTIC/N_SIGN_SWEEP/N_SIGN_TAIL/N_KEYGEN_STOCH`.
Quem usar `PQC_N=30` acha que mudou o N e não mudou nada.

**Correção:** remover `PQC_N ?= 10` (linha 7), tirar `PQC_N=$(PQC_N)` dos alvos
`pqc-build`/`pqc-flash` (linhas 103, 109) e apagar o comentário
"N customizável: make pqc-bench PQC_N=20" (linha 80).

### 11. Comentário errado no `pqc-fast-bench`

**Local:** `Makefile:91`

**Problema:** diz "só ML-DSA + Falcon, 2 iterações, 2 tamanhos"; na verdade o FAST_BENCH
do PQC roda os **6 algoritmos e 9 tamanhos** com N reduzido (o `make help` e a documentação
descrevem certo).

**Correção:** trocar o comentário por
`## PQC smoke test: mesmos 6 algoritmos e 9 tamanhos, N mínimo (2/2/4/4)`.

### 12. LittleFS documentado como ativo, mas desativado no código

**Local:** `components/CryptoAPI/src/CryptoAPI.cpp:27-35` vs documentação ("I/O via LittleFS
(chaves/assinaturas são gravadas em arquivos)") e `partitions.csv` (partição 512K).

**Problema:** o `init_littlefs()` está comentado — o I/O de arquivos nunca roda;
`close_littlefs()` e a partição são vestigiais. A documentação promete um comportamento
que não existe.

**Correção (escolher uma):**
- *(a)* Atualizar a documentação: "LittleFS presente mas desativado (init comentado em
  CryptoAPI.cpp); a partição existe para reativação futura"; ou
- *(b)* Reativar o `init_littlefs()` — só se algum experimento realmente precisar de
  persistência (hoje nenhum precisa; opção (a) é a recomendada).

### 13. Watchdog: config redundante

**Local:** `sdkconfig.defaults` (`CONFIG_ESP_TASK_WDT_TIMEOUT_S=60`) vs
`main/bench_pqc.cpp:592` e `main/main.cpp:655` (`esp_task_wdt_deinit()`).

**Problema:** ambos os `app_main` desligam o task-watchdog na primeira linha; o timeout de
60 s nunca entra em jogo. Não é bug, mas a documentação o lista como configuração crítica.

**Correção:** ou remover a linha do `sdkconfig.defaults` (e a menção na documentação), ou —
melhor — **remover o `esp_task_wdt_deinit()`** e confiar no timeout de 60 s: um firmware
travado passa a resetar sozinho em vez de pendurar uma coleta noturna. (Se optar por isso,
validar que nenhuma operação do escopo atual excede 60 s; o escopo curado já excluiu as
variantes de minutos.)

### 14. Comentários stale menores

| Local | Problema | Correção |
|---|---|---|
| `capture_c6.py:5,33` | Docstring fala em "Fase 3" e referencia `main.cpp:651`; no PQC o CSV é streaming na Fase 2 | Reescrever: "o firmware imprime o CSV (clássico: Fase 3; PQC: streaming na Fase 2)" e remover a referência de linha |
| `LiboqsModule.cpp:220` | Comentário "// Use ESP32 hardware RNG" acima do registro do RNG — stale: o default agora é CTR_DRBG determinístico | Trocar por "// Registra o RNG customizado (CTR_DRBG determinístico por default; HW com -DLIBOQS_HW_RNG=1)" |
| `bench_pqc.cpp:515` | Cita `analise_estatistica.py`, que não existe | Trocar por `analyze_pqc_stats.py` (coberto no item 3) |

---

## Verificado e OK (sem ação)

- Strings de teste têm exatamente os tamanhos declarados (32→8192 B, verificação programática);
- Mecanismo de repintura da stack + auto-teste `##CALIB##` coerentes com a correção do bug
  de unidade (sem `*4`, guard na direção certa);
- Índice `s256=3` do bloco de cauda aponta mesmo para 256 B;
- RNG determinístico semeado uma única vez por execução (preserva a variância da cauda);
- Os 54 `OQS_SIG_verify failed` no log são os testes negativos deliberados (6 configs × 9
  tamanhos), não erro.
