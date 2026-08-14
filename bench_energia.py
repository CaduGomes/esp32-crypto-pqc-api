#!/usr/bin/env python3
"""
bench_energia.py — Captura conjunta (bench PQC + potência INA226) sincronizada
pelo relógio do host, para estimar energia por operação no método do Lima (2025):
E = P × t, com P = potência média da config (INA226) e t = tempo da operação (bench).

Lê SIMULTANEAMENTE duas portas seriais:
  - C6 (DUT, /dev/ttyACM0): reseta via DTR/RTS para reiniciar o benchmark e captura
    o serial — linhas CSV (Config,Operation,...) e marcadores ##PROGRESS## / ##KEYGEN##.
  - INA226 (datalogger, /dev/ttyACM1): envia 'M' (Monitor Contínuo) e grava as
    amostras de tensão/corrente/potência.
Tudo é carimbado com time.time() do host (eixo comum), permitindo recortar a janela
de potência de cada config pelos marcadores do C6.

Saídas em resultados_energia/energia_<ts>_{ina,c6,marks}.csv e _c6.log.
Encerra ao ver 'BENCHMARK FINALIZADO' no C6 (ou Ctrl+C).

Uso:
    python3 bench_energia.py [PORT_C6] [PORT_INA]
    (defaults: /dev/ttyACM0  /dev/ttyACM1)
"""
import os
import re
import sys
import time
import threading
import datetime
import serial

PORT_C6  = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("PORT_C6",  "/dev/ttyACM0")
PORT_INA = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("PORT_INA", "/dev/ttyACM1")
BAUD = 115200
OUTDIR = "resultados_energia"
DONE_MARKER = "BENCHMARK FINALIZADO"

RE_PROGRESS = re.compile(r"##PROGRESS## fase=(\d+) cfg=(\d+) total=(\d+) name=(\S+)")
RE_KEYGEN   = re.compile(r"##KEYGEN## k=(\d+) total=(\d+) name=(\S+)")
# Aceita qualquer config (PQC LIBOQS_* e clássico MBEDTLS_/WOLFSSL_/MICROECC_),
# para a captura conjunta servir também ao ensaio clássico do T6. O cabeçalho
# "Config,Operation,..." não casa (após a 1ª vírgula vem "Operation", não a op).
RE_CSVLINE  = re.compile(r"^([A-Za-z0-9_]+),(KeyGen|Sign|Verify),")

done = threading.Event()        # encerra ambas as threads
bench_done = threading.Event()  # bench terminou; segue medindo idle pós-bench
IDLE_WINDOW_S = 6               # segundos de idle a medir após o FINALIZADO


def strip_idf(raw):
    """Remove prefixo de log do IDF: 'I (12345) TAG: msg' -> 'msg'. Limpa ANSI."""
    raw = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", raw)  # códigos ANSI
    raw = raw.replace("\x1b", "").lstrip("[K")
    m = re.match(r"^[IWE] \(\d+\) [^:]+: (.*)$", raw)
    return m.group(1) if m else raw


def _reopen(port, label):
    """Reabre uma porta que caiu (até 10 tentativas, 1 s entre elas)."""
    for attempt in range(1, 11):
        if done.is_set():
            return None
        time.sleep(1)
        try:
            s = serial.Serial(port, BAUD, timeout=1)
            s.reset_input_buffer()
            print(f"[{label}] {port} reconectada (tentativa {attempt})")
            return s
        except Exception:
            pass
    print(f"[{label}] ERRO: {port} não voltou após 10 tentativas.")
    return None


def ina_reader(holder, f_ina):
    """Lê amostras do INA226 (após 'M') e grava com host_time.

    holder = {"ser": Serial} — mutável para a reconexão ser visível ao main.
    Em caso de dropout (ex.: USB do datalogger caiu, já observado na bancada),
    tenta reconectar e reenviar 'M' em vez de morrer em silêncio.
    """
    f_ina.write("host_time,ts_ms,voltage_V,current_mA,current_net_mA,power_mW,energy_mWh\n")
    while not done.is_set():
        try:
            raw = holder["ser"].readline().decode("utf-8", "replace").strip()
        except Exception:
            print(f"\n[INA] dropout em {PORT_INA} — tentando reconectar...")
            s = _reopen(PORT_INA, "INA")
            if s is None:
                break
            holder["ser"] = s
            try:
                s.write(b"M"); time.sleep(0.2)   # religa o monitor contínuo
            except Exception:
                break
            continue
        if not raw:
            continue
        parts = raw.split(",")
        # linha de dado: 6 campos, primeiro é inteiro (timestamp ms)
        if len(parts) == 6 and parts[0].lstrip("-").isdigit():
            f_ina.write(f"{time.time():.6f},{raw}\n")


def c6_reader(holder, f_log, f_csv, f_marks):
    """Lê serial do C6: grava log cru, linhas CSV do bench e marcadores.

    holder = {"ser": Serial}. Dropouts geram marcadores dropout/reconnect no
    _marks.csv para a análise saber que houve buraco na captura.
    """
    f_csv.write("Config,Operation,StringSize,Type,Iteration,Time_us,HeapUsed,StackUsed\n")
    f_marks.write("host_time,kind,fase,idx,total,name\n")
    n_csv = 0
    while not done.is_set():
        try:
            raw = holder["ser"].readline().decode("utf-8", "replace").rstrip("\r\n")
        except Exception:
            f_marks.write(f"{time.time():.6f},dropout,,,,c6\n"); f_marks.flush()
            print(f"\n[C6] dropout em {PORT_C6} — tentando reconectar...")
            s = _reopen(PORT_C6, "C6")
            if s is None:
                break
            holder["ser"] = s
            f_marks.write(f"{time.time():.6f},reconnect,,,,c6\n"); f_marks.flush()
            continue
        if not raw:
            continue
        ht = time.time()
        clean = strip_idf(raw)
        f_log.write(f"{ht:.6f}\t{clean}\n")

        mp = RE_PROGRESS.search(clean)
        if mp:
            f_marks.write(f"{ht:.6f},progress,{mp.group(1)},{mp.group(2)},{mp.group(3)},{mp.group(4)}\n")
            f_marks.flush()
            print(f"  [F{mp.group(1)} {mp.group(2)}/{mp.group(3)}] {mp.group(4)}")
        mk = RE_KEYGEN.search(clean)
        if mk:
            f_marks.write(f"{ht:.6f},keygen,,{mk.group(1)},{mk.group(2)},{mk.group(3)}\n")
        if RE_CSVLINE.match(clean):
            f_csv.write(clean + "\n")
            n_csv += 1
        if DONE_MARKER in clean:
            f_marks.write(f"{ht:.6f},bench_end,,,,\n"); f_marks.flush()
            print(f"\n*** {DONE_MARKER} *** ({n_csv} linhas CSV)")
            bench_done.set()  # main mede o idle pós-bench antes de encerrar
            break


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    base = os.path.join(OUTDIR, f"energia_{ts}")
    print(f"C6={PORT_C6}  INA={PORT_INA}")
    print(f"Saída: {base}_*.{{csv,log}}\n")

    # 1) INA226: abre, reset, dispara monitor contínuo
    try:
        ina = serial.Serial(PORT_INA, BAUD, timeout=1)
    except Exception as e:
        print(f"ERRO abrindo INA ({PORT_INA}): {e}"); return 1
    try:
        ina.setDTR(False); ina.setRTS(True); time.sleep(0.1); ina.setRTS(False)
    except Exception:
        pass
    time.sleep(2); ina.reset_input_buffer()
    ina.write(b"M")
    time.sleep(0.2)

    # 2) C6: abre e reseta para reiniciar o benchmark
    try:
        c6 = serial.Serial(PORT_C6, BAUD, timeout=1)
    except Exception as e:
        print(f"ERRO abrindo C6 ({PORT_C6}): {e}"); ina.close(); return 1
    try:
        c6.setDTR(False); c6.setRTS(True); time.sleep(0.1); c6.setRTS(False)
    except Exception:
        pass
    c6.reset_input_buffer()

    f_ina   = open(f"{base}_ina.csv", "w")
    f_log   = open(f"{base}_c6.log", "w")
    f_csv   = open(f"{base}_c6.csv", "w")
    f_marks = open(f"{base}_marks.csv", "w")

    ina_holder = {"ser": ina}
    c6_holder  = {"ser": c6}
    t_ina = threading.Thread(target=ina_reader, args=(ina_holder, f_ina), daemon=True)
    t_c6  = threading.Thread(target=c6_reader,  args=(c6_holder, f_log, f_csv, f_marks), daemon=True)
    t_ina.start(); t_c6.start()
    print("Capturando (Ctrl+C para abortar)...\n")

    ina_warned = False
    try:
        while not bench_done.is_set() and not done.is_set():
            time.sleep(0.5)
            # Threads leitoras mortas não podem deixar a captura pendurada:
            # sem o C6 não há bench — aborta; sem o INA o bench ainda vale,
            # mas a série de potência fica incompleta — avisa uma vez.
            if not t_c6.is_alive() and not bench_done.is_set():
                print("\nERRO: leitor do C6 morreu (porta não voltou?). Abortando captura.")
                done.set()
            if not t_ina.is_alive() and not ina_warned:
                print("\nAVISO: leitor do INA morreu — potência incompleta deste ponto em diante.")
                ina_warned = True
        if bench_done.is_set() and not done.is_set():
            # C6 entrou no loop ocioso pós-bench: mede o idle real desta bancada.
            print(f"Medindo idle pós-bench ({IDLE_WINDOW_S}s)...")
            f_marks.write(f"{time.time():.6f},idle_start,,,,\n"); f_marks.flush()
            time.sleep(IDLE_WINDOW_S)
            done.set()
    except KeyboardInterrupt:
        print("\nAbortado pelo usuário."); done.set()

    time.sleep(0.5)
    for fh in (f_ina, f_log, f_csv, f_marks):
        fh.flush(); fh.close()
    for h in (ina_holder, c6_holder):
        try:
            h["ser"].close()
        except Exception:
            pass
    print(f"\nArquivos salvos em {base}_*")
    print("Próximo: python3 analyze_energia.py " + base)
    return 0


if __name__ == "__main__":
    sys.exit(main())
