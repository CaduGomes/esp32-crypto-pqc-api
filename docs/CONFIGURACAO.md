# Configuração do Ambiente — Benchmark de Criptografia ESP32-C6

Este documento registra **toda a configuração** feita para colocar o framework de
benchmark em funcionamento no Linux, com duas placas: o **ESP32-C6** rodando os testes
de criptografia e um **ESP32 WROOM-32D** rodando o monitor de potência com INA226.

> Ambiente de referência: Linux (kernel 6.17), ESP-IDF **v5.5.1**, Python 3, usuário no
> grupo `dialout`.

---

## 1. Visão geral do hardware

São **duas placas** conectadas por USB ao computador:

| Porta serial   | Placa             | Chip USB                       | Função                                            |
|----------------|-------------------|--------------------------------|---------------------------------------------------|
| `/dev/ttyACM0` | **ESP32-C6**      | USB-JTAG nativo (`303a:1001`)  | Executa o benchmark de criptografia (ESP-IDF)     |
| `/dev/ttyACM1` | **ESP32 WROOM-32D** | CH340 (`1a86:55d4`)          | Executa `calibrate.ino` (monitor de potência INA226) |

> Como o C6 tem USB-JTAG nativo, ele aparece como *"Espressif USB JTAG/serial debug unit"*;
> a placa monitora usa um conversor CH340. É assim que se distingue qual é qual.
> Confirme com:
> ```bash
> for d in /dev/ttyACM0 /dev/ttyACM1; do
>   echo "== $d =="; udevadm info -q property -n $d | grep -E "ID_VENDOR=|ID_MODEL="
> done
> ```

O **INA226** é ligado por I²C à placa monitora (SDA = GPIO 21, SCL = GPIO 22, 400 kHz,
endereço `0x44`) e mede a corrente do C6 através de um *shunt* R100 (100 mΩ).

---

## 2. Ferramentas instaladas

Nenhuma dessas ferramentas existia no ambiente; foram instaladas durante a configuração.

### 2.1. pyserial (para os scripts Python de captura)
```bash
pip3 install --user pyserial
```

### 2.2. arduino-cli (para gravar o `calibrate.ino`)
Instalado em `~/.local/bin`:
```bash
mkdir -p ~/.local/bin
curl -fsSL https://raw.githubusercontent.com/arduino/arduino-cli/master/install.sh | BINDIR=~/.local/bin sh
```
> Garanta que `~/.local/bin` está no `PATH`:
> ```bash
> export PATH="$HOME/.local/bin:$PATH"
> ```

### 2.3. Core ESP32 do Arduino + biblioteca INA226
```bash
arduino-cli config init
arduino-cli config add board_manager.additional_urls \
  https://espressif.github.io/arduino-esp32/package_esp32_index.json
arduino-cli core update-index
arduino-cli core install esp32:esp32          # core Arduino-ESP32 (3.3.9)
arduino-cli lib install "INA226"              # lib do RobTillaart (0.6.6) — fornece INA226.h
```

> **Por que arduino-cli e não ESP-IDF para o `calibrate.ino`?** O `calibrate.ino` é um
> sketch Arduino puro (`setup()`/`loop()`, `Serial`, `Wire`, e a lib `INA226.h` do
> RobTillaart). Rodá-lo no ESP-IDF exigiria adicionar o `arduino-esp32` como componente,
> converter o `.ino` em `.cpp`, empacotar a lib INA226 e criar um projeto separado mirando
> o ESP32 clássico. O arduino-cli resolve isso direto.

---

## 3. Configuração do firmware do ESP32-C6 (ESP-IDF)

### 3.1. Target estava errado
O `sdkconfig` versionado vinha com `CONFIG_IDF_TARGET="esp32"` (ESP32 clássico). O projeto
mira o **C6**. Foi necessário trocar o target (isso regenera a config a partir do
`sdkconfig.defaults` e faz um *clean*):
```bash
source ~/esp/v5.5.1/esp-idf/export.sh
idf.py set-target esp32c6
```

### 3.2. Correção obrigatória no wolfSSL (bug de compilação no C6)

**Sintoma:** o build falhava em vários arquivos do wolfSSL com:
```
fatal error: esp32/rom/aes.h: No such file or directory
```

**Causa:** o wolfSSL 5.7.4 (código-fonte em `~/wolfssl/wolfssl-5.7.4-stable/`, **fora do
repositório** e não versionado) inclui, em
`wolfssl/wolfcrypt/port/Espressif/esp32-crypt.h`, o header de ROM `esp32/rom/aes.h` de forma
**fixa para qualquer chip** quando `ESP_IDF_VERSION_MAJOR >= 4`. Esse path só existe no
ESP32 clássico — no C6 o equivalente é `esp32c6/rom/aes.h`. (O bloco de SHA logo abaixo, no
mesmo arquivo, *é* target-aware; o bloco de AES era um descuido.)

Ao apontar o include para `esp32c6/rom/aes.h`, surge um **segundo** problema: o ROM aes.h do
C6 define `#define AES_BLOCK_SIZE 16`, que **colide** com o enum `AES_BLOCK_SIZE = 16` do
próprio wolfSSL (o ROM aes.h do ESP32 clássico não define essa macro, por isso só o C6
quebra). Conclusão: o wolfSSL **não usa AES por ROM/hardware no C6** — a implementação de
HW AES (`wolfcrypt/src/port/Espressif/esp32_aes.c`) é gateada apenas para
`CONFIG_IDF_TARGET_ESP32`. No C6 o AES roda em **software**.

**Correção aplicada (em duas partes):**

1. **`~/wolfssl/wolfssl-5.7.4-stable/wolfssl/wolfcrypt/port/Espressif/esp32-crypt.h`**
   (backup salvo como `esp32-crypt.h.bak`) — incluir o ROM aes.h **somente** no ESP32
   clássico:
   ```c
   #ifndef NO_AES
       /* wolfSSL só implementa HW AES via ROM no ESP32 clássico (esp32_aes.c,
        * gateado por CONFIG_IDF_TARGET_ESP32). Outros alvos usam AES por software,
        * e o ROM aes.h deles é incompatível (ex.: a série C define AES_BLOCK_SIZE,
        * colidindo com o enum do wolfSSL), então só o ESP32 clássico inclui o header. */
       #if defined(CONFIG_IDF_TARGET_ESP32) && ESP_IDF_VERSION_MAJOR >= 4
           #include "esp32/rom/aes.h"
       #elif defined(CONFIG_IDF_TARGET_ESP8266)
           /* no hardware includes for ESP8266*/
       #else
           /* TODO: Confirm for older versions: */
           /* #include "rom/aes.h" */
       #endif
   ```

2. **`components/wolfssl/include/user_settings.h`** (seção `CONFIG_IDF_TARGET_ESP32C6`,
   este arquivo **é** versionado no repo) — desabilitar o HW AES do wolfSSL no C6:
   ```c
   /* No ROM-based HW AES on the ESP32-C6 in wolfSSL 5.7.4 (esp32_aes.c HW path
    * is gated to CONFIG_IDF_TARGET_ESP32 only); use software AES here. */
   #define NO_WOLFSSL_ESP32_CRYPT_AES
   ```

> ⚠️ **Atenção:** como o código-fonte do wolfSSL fica em `~/wolfssl/` (fora do repositório),
> a alteração do item 1 **não é versionada**. Se o `~/wolfssl` for re-extraído/atualizado,
> reaplique o patch. O item 2 está dentro do repo e é preservado normalmente.

> **Impacto no TCC:** RSA e SHA continuam usando os aceleradores de hardware do C6;
> apenas o AES do wolfSSL passa a ser por software no C6. Isso reflete a realidade do port
> do wolfSSL (não há HW AES para o C6 nessa versão) e deve ser mencionado na análise.

### 3.3. Build e flash do C6
```bash
source ~/esp/v5.5.1/esp-idf/export.sh
idf.py build
idf.py -p /dev/ttyACM0 flash
```
Resultado do build: `CryptoAPI.bin` (~1,05 MB; ~14% de folga na partição de app).

---

## 4. Gravação do `calibrate.ino` na placa monitora

O arduino-cli exige que o `.ino` esteja numa pasta com o **mesmo nome** do arquivo:
```bash
export PATH="$HOME/.local/bin:$PATH"
mkdir -p /tmp/calibrate_sketch/calibrate
cp calibrate.ino /tmp/calibrate_sketch/calibrate/calibrate.ino

# (opcional) compilar para validar:
arduino-cli compile --fqbn esp32:esp32:esp32 /tmp/calibrate_sketch/calibrate

# gravar na placa monitora:
arduino-cli upload -p /dev/ttyACM1 --fqbn esp32:esp32:esp32 /tmp/calibrate_sketch/calibrate
```

Validação no boot da placa monitora (saída serial): INA226 detectado corretamente
(`Manufacturer ID: 0x5449` Texas Instruments, `Die ID: 0x2260`, I²C `0x44`).

---

## 5. Ajustes nos scripts Python de captura

### 5.1. `salva_logs.py` (captura de potência) — duas correções

O script original era específico de Windows e **não funcionava** no Linux como estava:

1. **Porta hardcoded `COM4`** → passou a aceitar a porta por argumento de linha de comando,
   variável de ambiente `INA226_PORT`, ou *default* por SO (`/dev/ttyACM1` no Linux):
   ```python
   default_port = 'COM4' if os.name == 'nt' else '/dev/ttyACM1'
   port = sys.argv[1] if len(sys.argv) > 1 else os.environ.get('INA226_PORT', default_port)
   ```

2. **Nunca enviava o comando que inicia o stream** → o `calibrate.ino` fica num menu e só
   começa a transmitir o CSV de potência ao receber o comando `'M'` (`monitorContinuous()`).
   Como `salva_logs.py` só lia a serial, ele não recebia nada. Passou a enviar `'M'` logo
   após conectar (e **nada mais** depois — qualquer byte adicional interrompe o stream, pois
   o firmware fica em `while(!Serial.available())`):
   ```python
   self.ser.write(b'M')
   self.ser.flush()
   ```

> O parser do `salva_logs.py` já ignora linhas não-CSV (cabeçalho e linhas `# PICO:`),
> então elas não atrapalham a captura.

### 5.2. `capture_c6.py` (captura dos resultados do C6) — **novo**

O `idf.py monitor` não salva facilmente a saída em arquivo. Foi criado o `capture_c6.py`,
que lê o serial do C6, grava o **log completo** e **extrai o CSV de resultados** (bloco
`Config,Operation,StringSize,Type,Iteration,Time_us,HeapUsed,StackUsed` da Fase 3) em
arquivos separados dentro de `resultados_c6/`.

---

## 6. Validação ponta a ponta

Ambas as placas foram verificadas em funcionamento:

- **C6 (`ttyACM0`)**: benchmark rodando e imprimindo resultados reais — ex.: `MBEDTLS_RSA_2048`
  com *keygen* ≈ 4683 ms, *sign* ≈ 577 ms, *verify* ≈ 31 ms, além de footprint de memória.
- **Monitor (`ttyACM1`)**: INA226 transmitindo CSV de potência (~94 mA, 3,46 V, ~326 mW com
  o C6 sob carga).

---

## 7. Resumo dos arquivos alterados/criados

| Arquivo | Status | O quê |
|---------|--------|-------|
| `components/wolfssl/include/user_settings.h` | editado (versionado) | `#define NO_WOLFSSL_ESP32_CRYPT_AES` na seção do C6 |
| `~/wolfssl/wolfssl-5.7.4-stable/.../esp32-crypt.h` | editado (**fora do repo**, backup `.bak`) | include do ROM aes.h restrito ao ESP32 clássico |
| `sdkconfig` | regenerado | target `esp32` → `esp32c6` |
| `salva_logs.py` | editado | porta configurável + envio do comando `'M'` |
| `capture_c6.py` | **criado** | captura/extração dos resultados do C6 |

Para o passo a passo de execução do benchmark, veja **[COMO_RODAR_O_BENCHMARK.md](COMO_RODAR_O_BENCHMARK.md)**.
