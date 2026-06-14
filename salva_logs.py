#!/usr/bin/env python3
"""
ESP32 INA226 - Captura Contínua Automática
Lê dados continuamente da COM4 e salva quando solicitado
"""

import serial
import time
import datetime
import os
import threading
import sys
from collections import deque
import select

class ContinuousMonitor:
    def __init__(self, port='COM4', baudrate=115200):
        self.port = port
        self.baudrate = baudrate
        self.ser = None
        self.running = False
        self.data_buffer = []  # Sem limite de tamanho
        self.output_dir = "logs_ina226"
        self.session_start = None
        self.total_samples = 0
        self.auto_save_enabled = True
        self.auto_save_interval = 5000  # Salvar a cada 5000 amostras
        self.last_auto_save = 0
        
        # Estatísticas em tempo real
        self.current_stats = {
            'last_current': 0,
            'last_power': 0,
            'last_voltage': 0,
            'min_current': 999,
            'max_current': 0,
            'avg_current': 0,
            'total_energy': 0,
            'baseline': 0,
            'sum_current': 0
        }
        
        # Criar diretório
        if not os.path.exists(self.output_dir):
            os.makedirs(self.output_dir)
    
    def connect(self):
        """Conecta ao ESP32"""
        try:
            self.ser = serial.Serial(self.port, self.baudrate, timeout=0.1)
            time.sleep(2)  # aguarda o ESP reiniciar (auto-reset ao abrir a porta)
            self.ser.reset_input_buffer()
            # Dispara o modo "Monitor Contínuo" (comando 'M') do calibrate.ino,
            # que transmite o CSV de potência. NÃO enviar mais nada depois disso,
            # pois qualquer byte adicional interrompe o stream (while !Serial.available()).
            self.ser.write(b'M')
            self.ser.flush()
            time.sleep(0.2)
            return True
        except Exception as e:
            print(f"Erro ao conectar: {e}")
            return False
    
    def reader_thread(self):
        """Thread que lê dados continuamente"""
        while self.running:
            try:
                if self.ser and self.ser.in_waiting:
                    line = self.ser.readline().decode('utf-8', errors='ignore').strip()
                    
                    if line:
                        # Processar linha
                        if line.startswith('#'):
                            # Linha de comentário/configuração
                            if 'Baseline' in line:
                                try:
                                    baseline = float(line.split(':')[-1].replace('mA', '').strip())
                                    self.current_stats['baseline'] = baseline
                                except:
                                    pass
                        elif ',' in line and not line.startswith('#'):
                            # Linha de dados CSV
                            self.parse_data(line)
                        
            except Exception as e:
                if self.running:
                    pass  # Ignora erros durante leitura
            
            time.sleep(0.001)
    
    def parse_data(self, line):
        """Processa linha de dados CSV"""
        try:
            parts = line.split(',')
            if len(parts) >= 6:
                data = {
                    'timestamp': int(parts[0]),
                    'voltage': float(parts[1]),
                    'current': float(parts[2]),
                    'current_net': float(parts[3]),
                    'power': float(parts[4]),
                    'energy': float(parts[5]),
                    'raw_line': line
                }
                
                # Adicionar ao buffer
                self.data_buffer.append(data)
                self.total_samples += 1
                
                # Auto-save se habilitado
                if self.auto_save_enabled:
                    if len(self.data_buffer) - self.last_auto_save >= self.auto_save_interval:
                        self.auto_save()
                        self.last_auto_save = len(self.data_buffer)
                
                # Atualizar estatísticas
                self.current_stats['last_current'] = data['current']
                self.current_stats['last_power'] = data['power']
                self.current_stats['last_voltage'] = data['voltage']
                self.current_stats['sum_current'] += data['current']
                
                if data['current'] < self.current_stats['min_current']:
                    self.current_stats['min_current'] = data['current']
                if data['current'] > self.current_stats['max_current']:
                    self.current_stats['max_current'] = data['current']
                
                self.current_stats['total_energy'] = data['energy']
                
                # Calcular média móvel
                if self.total_samples > 0:
                    self.current_stats['avg_current'] = self.current_stats['sum_current'] / self.total_samples
                
        except Exception as e:
            pass  # Ignora linhas mal formatadas
    
    def display_thread(self):
        """Thread que atualiza display"""
        while self.running:
            try:
                # Limpar tela
                os.system('cls' if os.name == 'nt' else 'clear')
                
                # Header
                print("ESP32 INA226 - MONITOR CONTINUO")
                print("="*50)
                print(f"Porta: {self.port} | Amostras: {self.total_samples}")
                
                # Tempo de execução
                if self.session_start:
                    runtime = time.time() - self.session_start
                    print(f"Tempo: {runtime:.1f}s")
                
                print("\n" + "-"*50)
                print("VALORES ATUAIS:")
                print(f"  Tensao:   {self.current_stats['last_voltage']:.3f} V")
                print(f"  Corrente: {self.current_stats['last_current']:.2f} mA")
                print(f"  Potencia: {self.current_stats['last_power']:.2f} mW")
                
                print("\nESTATISTICAS:")
                print(f"  Baseline: {self.current_stats['baseline']:.2f} mA")
                print(f"  Minima:   {self.current_stats['min_current']:.2f} mA")
                print(f"  Maxima:   {self.current_stats['max_current']:.2f} mA")
                print(f"  Media:    {self.current_stats['avg_current']:.2f} mA")
                
                print(f"\nENERGIA:")
                print(f"  Total:    {self.current_stats['total_energy']:.4f} mWh")
                
                print("\n" + "-"*50)
                print("COMANDOS:")
                print("  [S] - Salvar dados")
                print("  [C] - Limpar buffer")  
                print("  [A] - Analise rapida")
                print("  [T] - Toggle auto-save (atual: %s)" % ("ON" if self.auto_save_enabled else "OFF"))
                print("  [Q] - Sair")
                print("-"*50)
                
                # Mostrar info do buffer
                print(f"\nBuffer: {len(self.data_buffer)} amostras", end="")
                if self.auto_save_enabled:
                    print(f" | Auto-save a cada {self.auto_save_interval} amostras")
                else:
                    print(" | Auto-save desativado")
                
                # Mostrar últimas linhas
                if len(self.data_buffer) > 0:
                    print("\nUltimas leituras:")
                    for data in list(self.data_buffer)[-5:]:
                        print(f"  {data['timestamp']/1000:6.1f}s | "
                              f"{data['current']:6.1f}mA | "
                              f"{data['power']:6.1f}mW")
                
                time.sleep(1)  # Atualizar a cada segundo
                
            except Exception as e:
                time.sleep(1)
    
    def save_data(self, filename=None):
        """Salva dados do buffer em arquivo"""
        if len(self.data_buffer) == 0:
            print("\nBuffer vazio!")
            return None
        
        if not filename:
            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = os.path.join(self.output_dir, f"ina226_{timestamp}.csv")
        
        try:
            with open(filename, 'w', newline='', encoding='utf-8') as f:
                # Cabeçalho
                f.write("# INA226 ESP32C6 Continuous Monitoring\n")
                f.write(f"# Date: {datetime.datetime.now()}\n")
                f.write(f"# Samples: {len(self.data_buffer)}\n")
                f.write(f"# Baseline: {self.current_stats['baseline']:.2f} mA\n")
                f.write(f"# Min Current: {self.current_stats['min_current']:.2f} mA\n")
                f.write(f"# Max Current: {self.current_stats['max_current']:.2f} mA\n")
                f.write(f"# Avg Current: {self.current_stats['avg_current']:.2f} mA\n")
                
                # Cabeçalho CSV
                f.write("\nTimestamp(ms),Voltage(V),Current(mA),CurrentNet(mA),Power(mW),Energy(mWh)\n")
                
                # Dados com alta precisão
                for data in self.data_buffer:
                    f.write(f"{data['timestamp']},{data['voltage']:.6f},{data['current']:.4f},"
                           f"{data['current_net']:.4f},{data['power']:.4f},{data['energy']:.6f}\n")
            
            print(f"\nDados salvos: {filename}")
            print(f"{len(self.data_buffer)} amostras")
            return filename
            
        except Exception as e:
            print(f"\nErro ao salvar: {e}")
            return None
    
    def auto_save(self):
        """Salva dados automaticamente para evitar perda"""
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = os.path.join(self.output_dir, f"auto_save_{timestamp}.csv")
        
        try:
            with open(filename, 'w', newline='', encoding='utf-8') as f:
                f.write("# AUTO SAVE - INA226 Continuous Monitoring\n")
                f.write(f"# Date: {datetime.datetime.now()}\n")
                f.write(f"# Samples: {len(self.data_buffer)}\n")
                f.write("\nTimestamp(ms),Voltage(V),Current(mA),CurrentNet(mA),Power(mW),Energy(mWh)\n")
                
                for data in self.data_buffer:
                    f.write(f"{data['timestamp']},{data['voltage']:.3f},{data['current']:.2f},"
                           f"{data['current_net']:.2f},{data['power']:.2f},{data['energy']:.4f}\n")
            
            print(f"\n[AUTO-SAVE] {len(self.data_buffer)} amostras salvas em {filename}")
            
        except Exception as e:
            print(f"[AUTO-SAVE ERROR] {e}")
        """Análise rápida dos dados no buffer"""
        if len(self.data_buffer) == 0:
            print("\nSem dados para analisar")
            return
        
        print("\n" + "="*50)
        print("ANALISE RAPIDA")
        print("="*50)
        
        currents = [d['current'] for d in self.data_buffer]
        powers = [d['power'] for d in self.data_buffer]
        
        # Tempo total
        first_ts = self.data_buffer[0]['timestamp']
        last_ts = self.data_buffer[-1]['timestamp']
        duration = (last_ts - first_ts) / 1000  # segundos
        
        print(f"\nPERIODO:")
        print(f"  Duracao: {duration:.1f} segundos")
        print(f"  Amostras: {len(self.data_buffer)}")
        if duration > 0:
            print(f"  Taxa: {len(self.data_buffer)/duration:.1f} Hz")
        
        print(f"\nCORRENTE:")
        print(f"  Minima:  {min(currents):.2f} mA")
        print(f"  Maxima:  {max(currents):.2f} mA") 
        print(f"  Media:   {sum(currents)/len(currents):.2f} mA")
        
        # Calcular desvio padrão
        avg = sum(currents) / len(currents)
        variance = sum((x - avg) ** 2 for x in currents) / len(currents)
        std_dev = variance ** 0.5
        print(f"  Desvio:  {std_dev:.2f} mA")
        
        print(f"\nPOTENCIA:")
        print(f"  Minima:  {min(powers):.2f} mW")
        print(f"  Maxima:  {max(powers):.2f} mW")
        print(f"  Media:   {sum(powers)/len(powers):.2f} mW")
        
        # Detectar picos
        threshold = self.current_stats['baseline'] + 15
        peaks = [c for c in currents if c > threshold]
        if peaks:
            print(f"\nPICOS:")
            print(f"  Quantidade: {len(peaks)}")
            print(f"  Maior pico: {max(peaks):.2f} mA")
        
        input("\nPressione ENTER para continuar...")
    
    def start_monitoring(self):
        """Inicia monitoramento contínuo"""
        if not self.connect():
            return False
        
        self.running = True
        self.session_start = time.time()
        
        # Iniciar threads
        reader = threading.Thread(target=self.reader_thread)
        reader.daemon = True
        reader.start()
        
        display = threading.Thread(target=self.display_thread)
        display.daemon = True
        display.start()
        
        # Loop principal para comandos
        while self.running:
            try:
                # Verificar input do usuário (compatível com Windows)
                if sys.stdin in select.select([sys.stdin], [], [], 0)[0] if os.name != 'nt' else False:
                    cmd = input().upper()
                    self.process_command(cmd)
                
                # Para Windows, usar método alternativo
                if os.name == 'nt':
                    import msvcrt
                    if msvcrt.kbhit():
                        cmd = msvcrt.getch().decode('utf-8', errors='ignore').upper()
                        self.process_command(cmd)
                
                time.sleep(0.1)
                
            except KeyboardInterrupt:
                self.running = False
                break
        
        self.stop_monitoring()
        return True
    
    def process_command(self, cmd):
        """Processa comando do usuário"""
        if cmd == 'S':
            self.save_data()
            time.sleep(2)
        
        elif cmd == 'C':
            self.data_buffer = []  # Limpa lista ao invés de clear()
            self.total_samples = 0
            self.current_stats['sum_current'] = 0
            self.current_stats['min_current'] = 999
            self.current_stats['max_current'] = 0
            self.last_auto_save = 0
            print("\nBuffer limpo!")
            time.sleep(1)
        
        elif cmd == 'A':
            self.quick_analysis()
        
        elif cmd == 'T':
            self.auto_save_enabled = not self.auto_save_enabled
            if self.auto_save_enabled:
                print(f"\nAuto-save ATIVADO (a cada {self.auto_save_interval} amostras)")
            else:
                print("\nAuto-save DESATIVADO")
            time.sleep(2)
        
        elif cmd == 'Q':
            self.running = False
    
    def stop_monitoring(self):
        """Para o monitoramento"""
        self.running = False
        time.sleep(0.5)
        
        if self.ser:
            self.ser.close()
        
        print("\nMonitoramento parado")
        
        # Perguntar se quer salvar
        if len(self.data_buffer) > 0:
            resp = input("\nSalvar dados antes de sair? [S/N]: ").upper()
            if resp == 'S':
                self.save_data()

def main():
    # Porta: 1) argumento de linha de comando, 2) variável de ambiente INA226_PORT,
    # 3) default por SO (Linux: /dev/ttyACM1, Windows: COM4)
    default_port = 'COM4' if os.name == 'nt' else '/dev/ttyACM1'
    port = sys.argv[1] if len(sys.argv) > 1 else os.environ.get('INA226_PORT', default_port)

    print("ESP32 INA226 - MONITOR CONTINUO")
    print(f"Porta: {port}")
    print("="*50)

    monitor = ContinuousMonitor(port=port)
    
    try:
        monitor.start_monitoring()
    except Exception as e:
        print(f"\nErro: {e}")
    finally:
        print("\nPrograma finalizado")

if __name__ == "__main__":
    # Se Windows, configurar console para UTF-8
    if os.name == 'nt':
        os.system('chcp 65001 > nul 2>&1')
    
    main()