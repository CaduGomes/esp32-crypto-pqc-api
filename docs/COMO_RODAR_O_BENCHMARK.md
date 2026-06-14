# Como Rodar o Benchmark — Passo a Passo

Guia prático para executar o benchmark de criptografia no **ESP32-C6** e capturar, ao mesmo
tempo, os resultados de **tempo/memória** (no próprio C6) e de **potência/energia** (na placa
monitora com INA226).

> Pré-requisito: o ambiente já deve estar configurado conforme **[CONFIGURACAO.md](CONFIGURACAO.md)**
> (ferramentas instaladas, firmware do C6 e `calibrate.ino` já gravados).

---

## Visão geral da montagem

São duas placas trabalhando juntas:

- **ESP32-C6** → executa os algoritmos de criptografia.
- **ESP32 WROOM-32D + INA226** → mede a corrente/potência consumida pelo C6.

![Montagem completa rodando o benchmark: ESP32-C6, placa monitora e módulo INA226](imgs/placa-rodando-bench.jpeg)
*Figura 1 — Montagem completa do setup de medição (em operação): as duas placas ESP32 e o
módulo INA226 (placa azul, à esquerda) montados na mesma protoboard/perfboard, com a entrada
de alimentação (VIN) e o regulador no topo. O shunt R100 fica em série com a alimentação do
C6 e o INA226 é lido por I²C (SDA = GPIO 21, SCL = GPIO 22) pela placa monitora.*

<!-- Espaços reservados para imagens adicionais (descomente quando tiver os arquivos): -->
<!-- ![Detalhe das ligações do INA226](imgs/ligacoes_ina226.jpg) -->
<!-- *Figura 2 — Detalhe das ligações do shunt e do I²C.* -->

---

## Passo 0 — Conferir as conexões USB

Com as duas placas conectadas, confirme as portas:

```bash
for d in /dev/ttyACM0 /dev/ttyACM1; do
  echo "== $d =="; udevadm info -q property -n $d | grep -E "ID_VENDOR=|ID_MODEL="
done
```

Você deve ver:
- `/dev/ttyACM0` → **Espressif USB JTAG/serial** = **ESP32-C6** (roda a criptografia).
- `/dev/ttyACM1` → **CH340 / USB Single Serial** = **placa monitora** (roda o `calibrate.ino`).

> Se as portas vierem trocadas (ex.: `ttyACM0`/`ttyACM1` invertidas), basta usar a porta
> correta nos comandos abaixo.

<!-- IMAGEM: (opcional) foto dos dois cabos USB conectados ao computador -->
<!-- ![Conexões USB](imgs/conexoes_usb.jpg) -->

---

## Passo 1 — (Opcional) Regravar os firmwares

Só é necessário se você alterou o código. Caso contrário, pule para o Passo 2.

**Firmware do C6 (testes de criptografia):**
```bash
cd ~/Desktop/facul/TCC/esp32-crypto-pqc-api
source ~/esp/v5.5.1/esp-idf/export.sh
idf.py build
idf.py -p /dev/ttyACM0 flash
```

**Firmware da placa monitora (`calibrate.ino`):**
```bash
export PATH="$HOME/.local/bin:$PATH"
mkdir -p /tmp/calibrate_sketch/calibrate
cp ~/Desktop/facul/TCC/esp32-crypto-pqc-api/calibrate.ino /tmp/calibrate_sketch/calibrate/
arduino-cli upload -p /dev/ttyACM1 --fqbn esp32:esp32:esp32 /tmp/calibrate_sketch/calibrate
```

---

## Passo 2 — Escolher quais algoritmos testar (opcional)

Os algoritmos/bibliotecas testados são definidos no array `test_configs[]` em
[`main/main.cpp`](../main/main.cpp). Habilite/desabilite as linhas desejadas (mbedTLS,
wolfSSL, micro-ecc, liboqs/PQC) e o número de iterações:

```c
#define NUM_KEY_GENERATIONS 10
#define NUM_SIGN_TESTS      10
#define NUM_VERIFY_TESTS    10
```

Se alterar, **regrave o C6** (Passo 1).

> ⚠️ Algoritmos pós-quânticos (SLH-DSA, ML-DSA, etc.) podem levar dezenas de segundos por
> operação — o benchmark completo pode demorar bastante.

---

## Passo 3 — Iniciar a captura de POTÊNCIA (placa monitora)

Abra **um terminal** e rode:

```bash
cd ~/Desktop/facul/TCC/esp32-crypto-pqc-api
python3 salva_logs.py /dev/ttyACM1
```

O que acontece:
- O script conecta no `/dev/ttyACM1`, envia o comando `M` e a placa monitora começa a
  transmitir o CSV de potência (~100 Hz).
- Os dados são acumulados e salvos em `logs_ina226/` (auto-save a cada 5000 amostras).

Teclas dentro do `salva_logs.py`:
- **S** — salvar agora (`logs_ina226/ina226_<data-hora>.csv`)
- **A** — análise rápida (min/máx/média, picos)
- **C** — limpar buffer
- **Q** — sair (pergunta se quer salvar)

<!-- IMAGEM: (opcional) print do terminal com o salva_logs.py rodando -->
<!-- ![salva_logs.py em execução](imgs/salva_logs_terminal.png) -->

---

## Passo 4 — Iniciar a captura dos RESULTADOS (ESP32-C6)

Abra **um segundo terminal** e rode:

```bash
cd ~/Desktop/facul/TCC/esp32-crypto-pqc-api
python3 capture_c6.py /dev/ttyACM0
```

O que acontece:
- O script lê o serial do C6 e grava em `resultados_c6/`:
  - `c6_<data-hora>.log` — log completo (com mensagens de boot do ESP-IDF).
  - `c6_<data-hora>.csv` — apenas o CSV de resultados:
    `Config,Operation,StringSize,Type,Iteration,Time_us,HeapUsed,StackUsed`.
- Encerre com **Ctrl+C** quando o benchmark terminar.

> Alternativa só para *visualizar* (sem salvar arquivo separado):
> ```bash
> source ~/esp/v5.5.1/esp-idf/export.sh
> idf.py -p /dev/ttyACM0 monitor      # sair com Ctrl+]
> ```

---

## Passo 5 — Sincronizar e rodar

O benchmark começa automaticamente quando o C6 liga/reseta (há uma contagem de 5 s antes da
Fase 1). Para uma rodada **sincronizada** entre potência e tempo:

1. Deixe o **Passo 3** (potência) já rodando.
2. Inicie o **Passo 4** (resultados do C6).
3. **Resete o C6** para o benchmark começar do zero — aperte o botão **RST/EN** da placa.

<!-- IMAGEM: detalhe do botão RST/EN no ESP32-C6 (descomente quando tiver o arquivo) -->
<!-- ![Botão de reset do ESP32-C6](imgs/botao_reset_c6.jpg) -->
<!-- *Figura 3 — Botão RST/EN do ESP32-C6, usado para reiniciar o benchmark.* -->

> O reset por software pelo USB-JTAG nativo do C6 é incerto; por isso o reset pelo **botão**
> é o método recomendado para iniciar uma rodada limpa.

O C6 executa três fases para **cada** configuração:
1. **Profiling de memória** (heap/stack de init, keygen, 1º sign, 1º verify).
2. **Medições** (10× keygen; 10× sign + 10× verify por tamanho de mensagem).
3. **Relatório** (imprime os resultados, incluindo o CSV).

---

## Passo 6 — Coletar os resultados

Ao terminar:

- **Potência:** no terminal do `salva_logs.py`, tecle **S** para salvar e depois **Q**.
  Arquivos em `logs_ina226/`.
- **Resultados do C6:** tecle **Ctrl+C** no `capture_c6.py`. Arquivos em `resultados_c6/`.

Estrutura final dos dados:

```
esp32-crypto-pqc-api/
├── logs_ina226/         # CSV de potência (tempo, tensão, corrente, potência, energia)
│   └── ina226_AAAAMMDD_HHMMSS.csv
└── resultados_c6/       # resultados do benchmark
    ├── c6_AAAAMMDD_HHMMSS.log    # log completo
    └── c6_AAAAMMDD_HHMMSS.csv    # CSV de tempo/memória por operação
```

Para a análise final, correlacione os dois CSVs **pelo tempo** (o C6 imprime o tempo de cada
operação; o INA226 registra a potência ao longo do tempo).

---

## Solução de problemas

| Problema | Causa provável | O que fazer |
|----------|----------------|-------------|
| `Erro ao conectar` / `could not open port` | Porta errada, placa desconectada, ou outro programa usando a porta | Confira a porta (Passo 0); feche `idf.py monitor`/Serial Monitor que esteja com a porta aberta |
| `salva_logs.py` não mostra dados de potência | `calibrate.ino` não recebeu o `M`, ou INA226 não detectado | Reabra o script; verifique no boot da monitora se o INA226 foi detectado (`Die ID: 0x2260`) |
| `Permission denied` em `/dev/ttyACM*` | Usuário fora do grupo `dialout` | `sudo usermod -aG dialout $USER` e reabrir a sessão |
| Nada aparece no `capture_c6.py` | C6 não resetou / benchmark já terminou | Aperte o botão **RST/EN** do C6 (Passo 5) |
| Build do C6 falha em `esp32/rom/aes.h` | Patch do wolfSSL não aplicado | Veja a seção 3.2 de **[CONFIGURACAO.md](CONFIGURACAO.md)** |

---

## Espaço para imagens adicionais

<!-- Adicione aqui outras fotos/diagramas que quiser incluir no TCC -->

<!-- ![Diagrama de blocos do setup](imgs/diagrama_blocos.png) -->
<!-- *Figura X — Diagrama de blocos do setup de medição.* -->
