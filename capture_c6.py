#!/usr/bin/env python3
"""
Captura a saída serial do ESP32-C6 (benchmark de criptografia) para um arquivo.

O firmware imprime o CSV de resultados (clássico: bloco na Fase 3; PQC:
streaming durante a Fase 2) com o cabeçalho:
    Config,Operation,StringSize,Type,Iteration,Time_us,HeapUsed,StackUsed

Este script grava TODO o log (com timestamps de boot do IDF) em
    resultados_c6/c6_<data-hora>.log
e também extrai só as linhas CSV de resultados em
    resultados_c6/c6_<data-hora>.csv

Uso:
    python3 capture_c6.py [porta]
    (porta padrão: /dev/ttyACM0)

Pressione Ctrl+C para encerrar a captura.
"""
import serial
import sys
import os
import re
import time
import datetime

PORT = sys.argv[1] if len(sys.argv) > 1 else "/dev/ttyACM0"
BAUD = 115200
OUTDIR = "resultados_c6"

# Cabeçalho exato do CSV impresso pelo firmware (main.cpp e bench_pqc.cpp)
CSV_HEADER = "Config,Operation,StringSize,Type,Iteration"

# Mensagem impressa pelo firmware ao terminar todos os benchmarks
DONE_MARKER = "BENCHMARK FINALIZADO"

# Marcadores de progresso inseridos no firmware
RE_PROGRESS = re.compile(r'##PROGRESS## fase=(\d+) cfg=(\d+) total=(\d+) name=(\S+)')
RE_KEYGEN   = re.compile(r'##KEYGEN## k=(\d+) total=(\d+) name=(\S+)')


def _strip_idf_prefix(raw):
    """Remove prefixo 'I (12345) TAG: ' do log do ESP-IDF, se presente."""
    if raw.startswith("I (") and ") " in raw:
        raw = raw.split(") ", 1)[1]
        if ": " in raw:
            raw = raw.split(": ", 1)[1]
    return raw


def _fmt_time(seconds):
    seconds = int(seconds)
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h}h{m:02d}m{s:02d}s"
    if m:
        return f"{m}m{s:02d}s"
    return f"{s}s"


class ProgressBar:
    """Barra de progresso exibida em uma linha fixa no terminal."""

    def __init__(self):
        self.fase = 0
        self.cfg = 0
        self.total = 0
        self.name = ""
        self.keygen_k = 0
        self.keygen_total = 0
        self.start_time = time.time()
        self._last_status = ""

    def update_progress(self, fase, cfg, total, name):
        self.fase = fase
        self.cfg = cfg
        self.total = total
        self.name = name
        self.keygen_k = 0

    def update_keygen(self, k, total, name):
        self.keygen_k = k
        self.keygen_total = total

    def _build_status(self):
        if self.total == 0:
            return ""
        elapsed = time.time() - self.start_time

        # Progresso geral: fase 1 = primeira metade, fase 2 = segunda metade
        # Cada fase tem self.total configs
        phase_offset = (self.fase - 1) * self.total
        total_steps = self.total * 2  # fase 1 + fase 2
        done_steps = phase_offset + self.cfg
        pct = done_steps / total_steps

        bar_len = 20
        filled = int(bar_len * pct)
        bar = "█" * filled + "░" * (bar_len - filled)

        eta_str = "?"
        if pct > 0.01:
            eta = elapsed / pct * (1 - pct)
            eta_str = _fmt_time(eta)

        keygen_info = ""
        if self.keygen_k and self.keygen_total:
            keygen_info = f" | KeyGen {self.keygen_k}/{self.keygen_total}"

        return (
            f"[{bar}] F{self.fase} {self.cfg}/{self.total} "
            f"({pct:.0%}){keygen_info} | {self.name} "
            f"| {_fmt_time(elapsed)} dec / ETA {eta_str}"
        )

    def print_line(self, log_line):
        """Imprime uma linha de log normal e mantém a barra abaixo."""
        status = self._build_status()
        # Limpa linha atual, imprime o log, depois a barra
        sys.stdout.write(f"\r\033[K{log_line}\n")
        if status:
            sys.stdout.write(f"\r\033[K{status}")
        sys.stdout.flush()
        self._last_status = status

    def clear(self):
        sys.stdout.write("\r\033[K")
        sys.stdout.flush()


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    log_path = os.path.join(OUTDIR, f"c6_{ts}.log")
    csv_path = os.path.join(OUTDIR, f"c6_{ts}.csv")

    print(f"Porta: {PORT} @ {BAUD}")
    print(f"Log completo : {log_path}")
    print(f"CSV resultados: {csv_path}")
    print("Capturando... (Ctrl+C para parar)\n")

    try:
        ser = serial.Serial(PORT, BAUD, timeout=1)
    except Exception as e:
        print(f"Erro ao abrir {PORT}: {e}")
        sys.exit(1)

    # Tenta resetar o C6 para iniciar o benchmark do zero (best-effort).
    try:
        ser.setDTR(False)
        ser.setRTS(True)
        time.sleep(0.1)
        ser.setRTS(False)
        time.sleep(0.1)
    except Exception:
        pass
    ser.reset_input_buffer()

    csv_in_section = False
    n_csv = 0
    pb = ProgressBar()

    def _reconnect():
        """Tenta reconectar à porta após desconexão (ex: hard reset USB do C6)."""
        nonlocal ser
        try:
            ser.close()
        except Exception:
            pass
        for attempt in range(1, 11):
            time.sleep(1)
            try:
                ser = serial.Serial(PORT, BAUD, timeout=1)
                ser.reset_input_buffer()
                pb.print_line(f"[reconectado em {PORT} após {attempt}s]")
                return True
            except Exception:
                pb.print_line(f"[aguardando porta {PORT}... {attempt}/10]")
        return False

    with open(log_path, "w") as flog, open(csv_path, "w") as fcsv:
        try:
            while True:
                try:
                    raw = ser.readline().decode("utf-8", errors="replace").rstrip("\r\n")
                except serial.SerialException:
                    pb.print_line("[porta desconectada — aguardando hard reset...]")
                    if not _reconnect():
                        print("\nNão foi possível reconectar. Encerrando.")
                        break
                    continue
                if not raw:
                    continue

                flog.write(raw + "\n")
                flog.flush()

                clean = _strip_idf_prefix(raw)

                # Progresso — atualiza barra (não imprime no log como linha normal)
                m = RE_PROGRESS.search(clean)
                if m:
                    pb.update_progress(int(m.group(1)), int(m.group(2)),
                                       int(m.group(3)), m.group(4))
                    pb.print_line(raw)
                    continue

                m = RE_KEYGEN.search(clean)
                if m:
                    pb.update_keygen(int(m.group(1)), int(m.group(2)), m.group(3))
                    pb.print_line(raw)
                    continue

                # Fim do benchmark — sai automaticamente
                if DONE_MARKER in raw:
                    pb.clear()
                    print(f"\n\nBenchmark concluído! {n_csv} linhas CSV de resultados salvas.")
                    print(f"Log  : {log_path}")
                    print(f"CSV  : {csv_path}")
                    break

                pb.print_line(raw)

                # Detecta o início do bloco CSV de resultados e o grava à parte.
                if CSV_HEADER in clean:
                    csv_in_section = True
                    line = clean[clean.index(CSV_HEADER):]
                    fcsv.write(line + "\n")
                    fcsv.flush()
                    continue

                if csv_in_section:
                    candidate = clean
                    if candidate.count(",") >= 7:
                        fcsv.write(candidate + "\n")
                        fcsv.flush()
                        n_csv += 1

        except KeyboardInterrupt:
            pb.clear()
            print(f"\n\nCaptura interrompida. {n_csv} linhas CSV de resultados salvas.")
        finally:
            ser.close()


if __name__ == "__main__":
    main()
