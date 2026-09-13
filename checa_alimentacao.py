#!/usr/bin/env python3
"""
Pré-voo da bancada: confirma que o trilho de 3,3 V está ESTÁVEL antes de
queimar horas num benchmark.

Motivo de existir: em 07/set/2026 um run de 5,4 h foi perdido porque a fonte
degradou de 3,402 V para 3,132 V ao longo de 2 h (carga constante em ~39 mA),
disparando o brownout detector do C6 no meio da coleta. Os runs válidos de
junho ficaram entre 3,39 V e 3,44 V com deriva abaixo de 1% em 9,4 h.

Uso:  python3 checa_alimentacao.py [PORTA_INA] [MINUTOS]
      (defaults: /dev/ttyACM1  10)

Não precisa do C6 rodando nada — mede o trilho como ele está.
"""
import os
import statistics
import sys
import time

import serial

PORT = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("PORT_INA", "/dev/ttyACM1")
MIN = float(sys.argv[2]) if len(sys.argv) > 2 else 10.0
BAUD = 115200

# Critérios derivados dos runs bons de junho (ver docstring)
V_MIN_ABS = 3.35     # abaixo disto o brownout fica ao alcance
DERIVA_MAX = 0.5     # % entre o primeiro e o último décimo da janela


def main():
    print(f"INA={PORT}   janela={MIN:.0f} min")
    try:
        ina = serial.Serial(PORT, BAUD, timeout=1)
    except Exception as e:
        print(f"ERRO abrindo {PORT}: {e}")
        return 2
    try:
        ina.setDTR(False)
        ina.setRTS(True)
        time.sleep(0.1)
        ina.setRTS(False)
    except Exception:
        pass
    time.sleep(2)
    ina.reset_input_buffer()
    ina.write(b"M")          # monitor contínuo (mesmo comando do bench_energia)
    time.sleep(0.2)

    vs, cs = [], []
    t0 = time.time()
    fim = t0 + MIN * 60
    prox = t0 + 30
    print("hora      amostras   V atual   V média   mA média")
    while time.time() < fim:
        raw = ina.readline()
        if not raw:
            continue
        p = raw.decode("utf-8", "replace").strip().split(",")
        if len(p) < 5:
            continue
        try:
            v = float(p[1])
            c = float(p[2])
        except ValueError:
            continue
        if not (2.0 < v < 6.0):     # descarta linha de menu/ruído
            continue
        vs.append(v)
        cs.append(c)
        if time.time() >= prox and vs:
            print(f"{time.strftime('%H:%M:%S')}  {len(vs):8}  {vs[-1]:7.3f}  "
                  f"{statistics.mean(vs):7.3f}  {statistics.mean(cs):8.1f}")
            prox += 30
    ina.close()

    if len(vs) < 50:
        print(f"\nFALHA: só {len(vs)} amostras. O datalogger respondeu ao 'M'? "
              f"A porta é a certa? (o C6 é a OUTRA)")
        return 2

    n = max(len(vs) // 10, 1)
    ini, ult = statistics.mean(vs[:n]), statistics.mean(vs[-n:])
    deriva = 100 * (ult - ini) / ini
    print(f"\n{'amostras':>14}: {len(vs)}")
    print(f"{'V inicial':>14}: {ini:.3f} V")
    print(f"{'V final':>14}: {ult:.3f} V")
    print(f"{'V mínima':>14}: {min(vs):.3f} V")
    print(f"{'deriva':>14}: {deriva:+.2f} %")
    print(f"{'corrente méd':>14}: {statistics.mean(cs):.1f} mA")

    ok = True
    if min(vs) < V_MIN_ABS:
        print(f"\nREPROVADO: tensão chegou a {min(vs):.3f} V "
              f"(mínimo aceitável {V_MIN_ABS:.2f} V)")
        ok = False
    if deriva < -DERIVA_MAX:
        print(f"\nREPROVADO: deriva de {deriva:+.2f}% em {MIN:.0f} min. "
              f"Extrapolando, some ~{abs(deriva)*6:.1f}% numa hora.")
        ok = False
    if ok:
        print(f"\nAPROVADO — trilho estável. Pode rodar o benchmark.")
        return 0
    print("\nVerificar: cabo e porta USB, hub alimentado, e o caminho de "
          "alimentação através do shunt do INA226.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
