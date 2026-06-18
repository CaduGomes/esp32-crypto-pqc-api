/*
 * INA226 - MONITORAMENTO ESP32C6 PARA CRIPTOGRAFIA
 * Para análise de consumo de algoritmos de assinatura digital
 * 
 * SHUNT: R100 = 0.1Ω (100mΩ)
 * ESP32 Monitor: WROOM-32D
 * ESP32 Alvo: ESP32C6
 */

#include <Wire.h>
#include "INA226.h"

INA226 INA(0x44);

// ============ CONFIGURAÇÃO PARA SHUNT R100 ============
const float SHUNT_RESISTANCE = 0.1;       // 100mΩ (R100) - VALOR CORRETO!
const float MAX_CURRENT = 0.5;            // 500mA máximo

// Fator de correção baseado na calibração (erro de 3.3%)
const float CORRECTION_FACTOR = 0.968;    // Corrige o erro de +3.3%
bool applyCorrection = true;              // Habilitar/desabilitar correção

// Modos de operação
enum MeasurementMode {
    MODE_PRECISION,    // Alta precisão, mais lento
    MODE_FAST,        // Captura rápida de transientes
    MODE_BALANCED     // Equilíbrio entre velocidade e precisão
};

// Variáveis para monitoramento
unsigned long startTime = 0;
float totalEnergy = 0;
int measurementCount = 0;
float baselineCurrent = 0;  // Corrente de idle do ESP32C6
MeasurementMode currentMode = MODE_BALANCED;

// Estrutura para armazenar medições de criptografia
struct CryptoMeasurement {
    const char* algorithm;
    float avgCurrent;
    float peakCurrent;
    float idleCurrent;
    float totalEnergy;
    unsigned long duration;
    int samples;
};

// Buffer circular para análise temporal
const int BUFFER_SIZE = 2000;
float currentBuffer[BUFFER_SIZE];
unsigned long timeBuffer[BUFFER_SIZE];
int bufferIndex = 0;

// Forward declarations
void configureMeasurementMode();

void setup() {
    Serial.begin(115200);
    delay(1000);
    
    Serial.println("\n╔══════════════════════════════════════════════╗");
    Serial.println("║   INA226 - MONITOR ESP32C6 CRIPTOGRAFIA     ║");
    Serial.println("║            Shunt: R100 (100mΩ)              ║");
    Serial.println("╚══════════════════════════════════════════════╝\n");
    
    // Inicializar I2C (ESP32 WROOM-32D padrão)
    Wire.begin(21, 22);
    Wire.setClock(400000);
    
    if (!INA.begin()) {
        Serial.println("❌ ERRO: INA226 não detectado!");
        Serial.println("   Verifique conexões:");
        Serial.println("   GPIO21 -> SDA");
        Serial.println("   GPIO22 -> SCL");
        while(1) delay(1000);
    }
    
    // CONFIGURAÇÃO COM SHUNT R100 CORRETO
    Serial.println("🔧 Configurando INA226...");
    Serial.printf("   Shunt: %.0f mΩ (R100)\n", SHUNT_RESISTANCE * 1000);
    Serial.printf("   Corrente Máx: %.0f mA\n", MAX_CURRENT * 1000);
    
    int result = INA.setMaxCurrentShunt(MAX_CURRENT, SHUNT_RESISTANCE, true);
    if (result != INA226_ERR_NONE) {
        Serial.printf("⚠️ Código de configuração: 0x%04X\n", result);
        if (result == INA226_ERR_SHUNTVOLTAGE_HIGH) {
            Serial.println("   Erro: Tensão do shunt muito alta!");
        } else if (result == INA226_ERR_MAXCURRENT_LOW) {
            Serial.println("   Erro: Corrente máxima muito baixa!");
        } else if (result == INA226_ERR_SHUNT_LOW) {
            Serial.println("   Erro: Valor do shunt muito baixo!");
        }
    }
    
    // Configuração inicial balanceada
    INA.setAverage(INA226_16_SAMPLES);
    INA.setBusVoltageConversionTime(INA226_1100_us);
    INA.setShuntVoltageConversionTime(INA226_1100_us);
    INA.setModeShuntBusContinuous();
    
    Serial.printf("   Current LSB: %.4f mA\n", INA.getCurrentLSB_mA());
    // Power LSB = Current LSB * 25 (conforme datasheet INA226)
    Serial.printf("   Power LSB: %.4f mW\n", INA.getCurrentLSB_mA() * 25);
    Serial.println("✅ Configuração completa!\n");
    
    // Validação inicial
    validateConfiguration();
    
    // Medir baseline
    measureBaseline();
    
    printMenu();
}

void printMenu() {
    Serial.println("\n📊 COMANDOS DISPONÍVEIS:");
    Serial.println("════════════════════════════════════════");
    Serial.println("  [B] - Medir corrente baseline (idle)");
    Serial.println("  [V] - Validar com resistor de teste");
    Serial.println("  [M] - Monitor contínuo");
    Serial.println("  [C] - Capturar perfil de criptografia");
    Serial.println("  [A] - Análise automática de algoritmo");
    Serial.println("  [E] - Estatísticas de energia");
    Serial.println("  [T] - Teste de precisão temporal");
    Serial.println("  [S] - Configurar modo de medição");
    Serial.println("  [D] - Exportar dados do buffer (CSV)");
    Serial.println("  [F] - Ativar/Desativar fator de correção");
    Serial.println("  [R] - Reset medições");
    Serial.println("  [I] - Informações do sistema");
    Serial.println("\nAguardando comando...");
}

void configureMeasurementMode() {
    Serial.println("\n⚙️ CONFIGURAÇÃO DO MODO DE MEDIÇÃO");
    Serial.println("════════════════════════════════════");
    Serial.println("Modos disponíveis:");
    Serial.println("  [1] PRECISÃO - Máxima precisão (128 amostras, 8.3ms)");
    Serial.println("  [2] RÁPIDO - Captura de transientes (1 amostra, 140µs)");
    Serial.println("  [3] BALANCEADO - Equilíbrio (16 amostras, 1.1ms)");
    Serial.print("\nEscolha o modo: ");
    
    while(Serial.available()) Serial.read();
    while(!Serial.available()) delay(10);
    
    char mode = Serial.read();
    while(Serial.available()) Serial.read();
    
    switch(mode) {
        case '1':
            currentMode = MODE_PRECISION;
            INA.setAverage(INA226_128_SAMPLES);
            INA.setBusVoltageConversionTime(INA226_8300_us);
            INA.setShuntVoltageConversionTime(INA226_8300_us);
            Serial.println("\n✅ Modo PRECISÃO configurado");
            Serial.println("   Taxa de amostragem: ~3 Hz");
            Serial.println("   Ideal para: medições de energia precisas");
            break;
            
        case '2':
            currentMode = MODE_FAST;
            INA.setAverage(INA226_1_SAMPLE);
            INA.setBusVoltageConversionTime(INA226_140_us);
            INA.setShuntVoltageConversionTime(INA226_140_us);
            Serial.println("\n✅ Modo RÁPIDO configurado");
            Serial.println("   Taxa de amostragem: ~3600 Hz");
            Serial.println("   Ideal para: captura de picos e transientes");
            break;
            
        case '3':
        default:
            currentMode = MODE_BALANCED;
            INA.setAverage(INA226_16_SAMPLES);
            INA.setBusVoltageConversionTime(INA226_1100_us);
            INA.setShuntVoltageConversionTime(INA226_1100_us);
            Serial.println("\n✅ Modo BALANCEADO configurado");
            Serial.println("   Taxa de amostragem: ~28 Hz");
            Serial.println("   Ideal para: uso geral");
            break;
    }
    
    INA.setModeShuntBusContinuous();
}

// Função auxiliar para obter corrente corrigida
float getCorrectedCurrent() {
    float current = abs(INA.getCurrent_mA());
    return applyCorrection ? (current * CORRECTION_FACTOR) : current;
}

void validateConfiguration() {
    Serial.println("🔍 VALIDAÇÃO DA CONFIGURAÇÃO");
    Serial.println("════════════════════════════");
    
    // Fazer múltiplas leituras para estabilizar
    float sumVoltage = 0, sumCurrent = 0, sumShunt = 0;
    int validSamples = 0;
    
    for(int i = 0; i < 10; i++) {
        delay(50);
        if(INA.isConversionReady()) {
            float v = INA.getBusVoltage();
            float c = getCorrectedCurrent();
            float s = INA.getShuntVoltage_mV();
            
            if(v > 2.0 && v < 4.0) {  // Filtrar leituras válidas
                sumVoltage += v;
                sumCurrent += c;
                sumShunt += s;
                validSamples++;
            }
        }
    }
    
    if(validSamples > 0) {
        float voltage = sumVoltage / validSamples;
        float current = sumCurrent / validSamples;
        float shuntVoltage = sumShunt / validSamples;
        
        Serial.printf("Tensão Bus: %.3f V\n", voltage);
        Serial.printf("Corrente: %.2f mA\n", current);
        Serial.printf("Tensão Shunt: %.3f mV\n", shuntVoltage);
        
        // Verificar consistência usando Lei de Ohm
        float calculatedCurrent = shuntVoltage / (SHUNT_RESISTANCE * 1000);
        Serial.printf("Corrente calculada (V=IR): %.2f mA\n", calculatedCurrent);
        
        float error = abs((current - calculatedCurrent) / calculatedCurrent) * 100;
        Serial.printf("Erro de consistência: %.1f%%\n", error);
        
        // Diagnóstico
        if(voltage > 3.0 && voltage < 3.6) {
            Serial.println("✅ Tensão OK (3.3V)");
        } else {
            Serial.println("⚠️ Tensão fora da faixa esperada");
        }
        
        if(current > 20 && current < 150) {
            Serial.println("✅ Corrente na faixa típica do ESP32C6");
        } else if(current < 20) {
            Serial.println("ℹ️ Corrente baixa - ESP32C6 em deep sleep?");
        } else {
            Serial.println("⚠️ Corrente alta - verificar se há picos");
        }
        
        if(error < 5) {
            Serial.println("✅ Medições consistentes");
        } else {
            Serial.println("⚠️ Inconsistência nas medições - verificar shunt");
        }
    } else {
        Serial.println("❌ Não foi possível obter leituras válidas");
    }
}

void measureBaseline() {
    Serial.println("\n📏 MEDINDO CORRENTE BASELINE");
    Serial.println("════════════════════════════");
    Serial.println("Certifique-se que o ESP32C6 está em idle...");
    delay(2000);
    
    float sumCurrent = 0;
    int validSamples = 0;
    const int targetSamples = 100;

    // Acumula apenas leituras com conversão pronta e divide pela contagem REAL.
    // Cada conversão leva ~35 ms (setAverage(16) x 1100 us bus+shunt); um loop com
    // delay fixo menor que isso, dividindo por uma contagem fixa, subestimaria o
    // baseline (era o bug: ~28/100 leituras válidas -> baseline ~3,5x menor).
    while(validSamples < targetSamples) {
        if(INA.isConversionReady()) {
            sumCurrent += getCorrectedCurrent();
            validSamples++;
        }
        delay(2);
    }

    baselineCurrent = sumCurrent / validSamples;
    Serial.printf("✅ Corrente baseline: %.2f mA (%d amostras válidas)\n",
                  baselineCurrent, validSamples);
}

void testWithResistor() {
    Serial.println("\n🧪 TESTE DE VALIDAÇÃO COM RESISTOR");
    Serial.println("═══════════════════════════════════");
    Serial.println("Resistores sugeridos: 33Ω, 47Ω, 68Ω ou 100Ω");
    Serial.println("Digite o valor do resistor em ohms:");
    
    while(Serial.available()) Serial.read();
    while(!Serial.available()) delay(10);
    
    float resistance = Serial.parseFloat();
    if(resistance < 10 || resistance > 1000) {
        Serial.println("❌ Valor inválido!");
        return;
    }
    
    Serial.printf("\nConecte o resistor de %.0fΩ entre VCC e GND do INA226\n", resistance);
    Serial.println("Pressione ENTER quando conectado...");
    
    while(Serial.available()) Serial.read();
    while(!Serial.available()) delay(10);
    while(Serial.available()) Serial.read();
    
    Serial.println("📊 Medindo (5 segundos)...");
    
    float sumCurrent = 0, sumVoltage = 0, sumShunt = 0;
    int validSamples = 0;
    
    for(int i = 0; i < 100; i++) {
        if(INA.isConversionReady()) {
            float v = INA.getBusVoltage();
            float c = abs(INA.getCurrent_mA());
            float s = INA.getShuntVoltage_mV();
            
            if(v > 2.0 && c > 5) {  // Filtrar leituras válidas
                sumVoltage += v;
                sumCurrent += c;
                sumShunt += s;
                validSamples++;
            }
        }
        delay(50);
    }
    
    if(validSamples < 20) {
        Serial.println("❌ Poucas amostras válidas - verifique conexões");
        return;
    }
    
    float avgCurrent = sumCurrent / validSamples;
    float avgVoltage = sumVoltage / validSamples;
    float avgShunt = sumShunt / validSamples;
    
    float expectedCurrent = (avgVoltage * 1000) / resistance;
    float error = ((avgCurrent - expectedCurrent) / expectedCurrent) * 100;
    
    Serial.println("\n📈 RESULTADOS:");
    Serial.println("─────────────────");
    Serial.printf("Tensão medida: %.3f V\n", avgVoltage);
    Serial.printf("Tensão shunt: %.3f mV\n", avgShunt);
    Serial.printf("Corrente esperada (V/R): %.2f mA\n", expectedCurrent);
    Serial.printf("Corrente medida: %.2f mA\n", avgCurrent);
    Serial.printf("Erro: %.1f%%\n", error);
    
    // Diagnóstico
    if(abs(error) < 3) {
        Serial.println("\n✅ CALIBRAÇÃO EXCELENTE!");
        Serial.println("   Shunt R100 está correto e funcionando perfeitamente.");
    } else if(abs(error) < 7) {
        Serial.println("\n✅ Calibração BOA");
        Serial.println("   Precisão adequada para monitoramento.");
    } else if(abs(error) < 15) {
        Serial.println("\n⚠️ Calibração ACEITÁVEL");
        Serial.println("   Considere verificar:");
        Serial.println("   - Valor real do resistor de teste");
        Serial.println("   - Qualidade das conexões");
    } else {
        Serial.println("\n❌ Erro ALTO - Possíveis causas:");
        Serial.println("   1. Shunt não é realmente R100 (100mΩ)");
        Serial.println("   2. Resistor de teste com valor incorreto");
        Serial.println("   3. Problemas de conexão");
        
        // Calcular qual seria o shunt real
        float apparentShunt = avgShunt / expectedCurrent;  // em mΩ
        Serial.printf("\n💡 Shunt aparente: %.1f mΩ\n", apparentShunt);
        
        if(abs(apparentShunt - 100) > 10) {
            Serial.printf("   Seu shunt pode ser R%.0f ao invés de R100\n", apparentShunt / 10 * 10);
        }
    }
}

void monitorContinuous() {
    Serial.println("\n📈 MONITOR CONTÍNUO - FORMATO CSV");
    Serial.println("══════════════════════════════════");
    Serial.println("Pressione qualquer tecla para parar");
    Serial.println("\nTempo(ms),Tensão(V),Corrente(mA),Corrente_Líquida(mA),Potência(mW),Energia(uWh)");
    
    unsigned long monitorStart = millis();
    float accumulatedEnergy = 0;
    unsigned long lastTime = monitorStart;
    
    while(!Serial.available()) {
        if(INA.isConversionReady()) {
            unsigned long currentTime = millis();
            unsigned long timestamp = currentTime - monitorStart;
            float deltaTime = (currentTime - lastTime) / 1000.0; // segundos
            
            float voltage = INA.getBusVoltage();
            float current = getCorrectedCurrent();
            float netCurrent = current - baselineCurrent;
            float power = voltage * current;
            
            // Calcular energia incremental
            float incrementalEnergy = power * deltaTime / 3.6; // uWh
            accumulatedEnergy += incrementalEnergy;
            
            // Saída CSV
            Serial.printf("%lu,%.3f,%.2f,%.2f,%.2f,%.2f\n", 
                         timestamp, voltage, current, netCurrent, power, accumulatedEnergy);
            
            // Detectar eventos significativos
            if(current > baselineCurrent + 30) {
                Serial.printf("# PICO: %.1f mA (%.1f mA acima do baseline) @ %lu ms\n", 
                             current, current - baselineCurrent, timestamp);
            }
            
            lastTime = currentTime;
        }
        delay(10);  // Taxa de amostragem: ~100Hz
    }
    
    while(Serial.available()) Serial.read();
    
    // Resumo final
    float totalTime = (millis() - monitorStart) / 1000.0;
    Serial.println("\n📊 RESUMO DA SESSÃO:");
    Serial.printf("Duração: %.1f segundos\n", totalTime);
    Serial.printf("Energia total: %.2f mWh\n", accumulatedEnergy / 1000);
    Serial.printf("Potência média: %.2f mW\n", (accumulatedEnergy / 1000) / (totalTime / 3600));
}

void cryptoProfiling() {
    Serial.println("\n🔐 CAPTURA DE PERFIL DE CRIPTOGRAFIA");
    Serial.println("══════════════════════════════════════");
    
    // Configurar automaticamente para modo rápido
    if(currentMode != MODE_FAST) {
        Serial.println("🔧 Configurando modo RÁPIDO para melhor captura...");
        currentMode = MODE_FAST;
        INA.setAverage(INA226_1_SAMPLE);
        INA.setBusVoltageConversionTime(INA226_140_us);
        INA.setShuntVoltageConversionTime(INA226_140_us);
        INA.setModeShuntBusContinuous();
        delay(100);  // Aguardar estabilização
    }
    
    Serial.println("Preparação:");
    Serial.println("1. ESP32C6 deve estar pronto para executar");
    Serial.println("2. Sincronize o início via Serial ou GPIO");
    Serial.println("\nTempo de captura (segundos, max 60):");
    
    while(Serial.available()) Serial.read();
    while(!Serial.available()) delay(10);
    
    int captureTime = Serial.parseInt();
    if(captureTime < 1 || captureTime > 60) captureTime = 30;
    
    Serial.printf("\nIniciando captura de %d segundos em 3...", captureTime);
    delay(1000);
    Serial.print("2...");
    delay(1000);
    Serial.print("1...");
    delay(1000);
    Serial.println("\n\n▶️ CAPTURANDO! Execute o algoritmo AGORA!");
    
    // Reset do buffer
    bufferIndex = 0;
    
    unsigned long captureStart = millis();
    unsigned long captureEnd = captureStart + (captureTime * 1000);
    
    float peakCurrent = 0;
    float sumCurrent = 0;
    int sampleCount = 0;
    
    // Captura de alta velocidade
    while(millis() < captureEnd && bufferIndex < BUFFER_SIZE) {
        if(INA.isConversionReady()) {
            float current = getCorrectedCurrent();
            unsigned long timestamp = millis() - captureStart;
            
            currentBuffer[bufferIndex] = current;
            timeBuffer[bufferIndex] = timestamp;
            bufferIndex++;
            
            sumCurrent += current;
            sampleCount++;
            
            if(current > peakCurrent) {
                peakCurrent = current;
            }
            
            // Feedback a cada segundo
            if(timestamp % 1000 < 10) {
                Serial.print(".");
            }
        }
        delayMicroseconds(500);  // ~2kHz de amostragem
    }
    
    Serial.println("\n\n⏹️ CAPTURA FINALIZADA!");
    
    // Análise dos dados capturados
    analyzeProfile(sampleCount, peakCurrent, sumCurrent);
}

void analyzeProfile(int samples, float peak, float sum) {
    Serial.println("\n📊 ANÁLISE DO PERFIL CAPTURADO:");
    Serial.println("════════════════════════════════");
    
    if(samples == 0) {
        Serial.println("❌ Nenhuma amostra capturada!");
        return;
    }
    
    float avgCurrent = sum / samples;
    float actualDuration = timeBuffer[bufferIndex-1] / 1000.0;
    
    // Análise estatística
    float variance = 0;
    int transitionCount = 0;
    float lastCurrent = currentBuffer[0];
    
    for(int i = 0; i < bufferIndex; i++) {
        float diff = currentBuffer[i] - avgCurrent;
        variance += diff * diff;
        
        // Contar transições significativas (>10mA)
        if(abs(currentBuffer[i] - lastCurrent) > 10) {
            transitionCount++;
        }
        lastCurrent = currentBuffer[i];
    }
    
    variance /= samples;
    float stdDev = sqrt(variance);
    
    // Calcular energia total
    float totalEnergy = 0;
    for(int i = 1; i < bufferIndex; i++) {
        float dt = (timeBuffer[i] - timeBuffer[i-1]) / 1000.0;
        float avgI = (currentBuffer[i] + currentBuffer[i-1]) / 2;
        totalEnergy += avgI * 3.3 * dt / 3600;  // mWh
    }
    
    // Detectar períodos de alta atividade
    int highActivityPeriods = 0;
    int consecutiveHigh = 0;
    float threshold = avgCurrent + stdDev;
    
    for(int i = 0; i < bufferIndex; i++) {
        if(currentBuffer[i] > threshold) {
            consecutiveHigh++;
            if(consecutiveHigh == 10) {  // 10 amostras consecutivas
                highActivityPeriods++;
            }
        } else {
            consecutiveHigh = 0;
        }
    }
    
    // Resultados
    Serial.printf("Duração real: %.2f segundos\n", actualDuration);
    Serial.printf("Amostras capturadas: %d\n", samples);
    Serial.printf("Taxa de amostragem: %.0f Hz\n", samples / actualDuration);
    Serial.println("\n📈 ESTATÍSTICAS DE CORRENTE:");
    Serial.printf("  Baseline (idle): %.1f mA\n", baselineCurrent);
    Serial.printf("  Média total: %.1f mA\n", avgCurrent);
    Serial.printf("  Média líquida: %.1f mA\n", avgCurrent - baselineCurrent);
    Serial.printf("  Pico máximo: %.1f mA\n", peak);
    Serial.printf("  Pico líquido: %.1f mA\n", peak - baselineCurrent);
    Serial.printf("  Desvio padrão: %.1f mA\n", stdDev);
    Serial.printf("  Transições: %d\n", transitionCount);
    Serial.printf("  Períodos ativos: %d\n", highActivityPeriods);
    Serial.println("\n⚡ CONSUMO ENERGÉTICO:");
    Serial.printf("  Energia total: %.4f mWh\n", totalEnergy);
    Serial.printf("  Potência média: %.2f mW\n", avgCurrent * 3.3);
    Serial.printf("  Energia/operação: %.2f µWh\n", totalEnergy * 1000 / max(highActivityPeriods, 1));
    
    // Identificação do algoritmo
    identifyAlgorithm(avgCurrent - baselineCurrent, peak - baselineCurrent, 
                      stdDev, highActivityPeriods, actualDuration);
}

void identifyAlgorithm(float avgNet, float peakNet, float stdDev, 
                       int activePeriods, float duration) {
    Serial.println("\n🔍 IDENTIFICAÇÃO DO ALGORITMO:");
    Serial.println("════════════════════════════════");
    
    // Perfis conhecidos para ESP32C6
    struct AlgorithmProfile {
        const char* name;
        float avgMin, avgMax;
        float peakMin, peakMax;
        const char* characteristics;
    };
    
    AlgorithmProfile profiles[] = {
        {"SHA-256", 5, 15, 15, 30, "Consumo constante, baixa variação"},
        {"AES-128/256", 8, 20, 20, 40, "Padrão regular, picos uniformes"},
        {"ECDSA P-256", 25, 45, 50, 80, "Picos distintos, alta variação"},
        {"EdDSA (Ed25519)", 30, 50, 60, 90, "Similar ao ECDSA, menos picos"},
        {"RSA-2048", 60, 100, 100, 150, "Consumo alto sustentado"},
        {"ChaCha20-Poly1305", 10, 25, 25, 45, "Padrão streaming, consumo médio"}
    };
    
    Serial.println("Candidatos prováveis:");
    bool identified = false;
    
    for(auto& profile : profiles) {
        if(avgNet >= profile.avgMin && avgNet <= profile.avgMax &&
           peakNet >= profile.peakMin && peakNet <= profile.peakMax) {
            Serial.printf("  ✓ %s\n", profile.name);
            Serial.printf("    %s\n", profile.characteristics);
            identified = true;
        }
    }
    
    if(!identified) {
        Serial.println("  ❓ Perfil não identificado");
        Serial.println("  Pode ser:");
        Serial.println("    - Algoritmo híbrido");
        Serial.println("    - Múltiplos algoritmos em sequência");
        Serial.println("    - Implementação não otimizada");
    }
    
    // Classificação por eficiência
    Serial.println("\n💡 CLASSIFICAÇÃO DE EFICIÊNCIA:");
    float efficiency = peakNet / avgNet;
    
    if(efficiency < 1.5) {
        Serial.println("  ⭐⭐⭐ EXCELENTE - Consumo muito uniforme");
    } else if(efficiency < 2.0) {
        Serial.println("  ⭐⭐ BOM - Picos controlados");
    } else if(efficiency < 3.0) {
        Serial.println("  ⭐ REGULAR - Picos significativos");
    } else {
        Serial.println("  ⚠️ BAIXA - Picos muito altos, otimização necessária");
    }
}

void autoAnalysis() {
    Serial.println("\n🤖 ANÁLISE AUTOMÁTICA DE ALGORITMOS");
    Serial.println("════════════════════════════════════");
    Serial.println("Este modo captura automaticamente quando detecta atividade");
    Serial.println("Pressione qualquer tecla para parar\n");
    
    int captureCount = 0;
    const float TRIGGER_THRESHOLD = baselineCurrent + 15;  // 15mA acima do idle
    
    while(!Serial.available()) {
        // Aguardar trigger
        float current = abs(INA.getCurrent_mA());
        
        if(current > TRIGGER_THRESHOLD) {
            captureCount++;
            Serial.printf("\n🎯 Atividade detectada #%d (%.1f mA)\n", captureCount, current);
            
            // Capturar por 5 segundos
            unsigned long captureStart = millis();
            bufferIndex = 0;
            float peakCurrent = 0;
            float sumCurrent = 0;
            
            while(millis() - captureStart < 5000 && bufferIndex < BUFFER_SIZE) {
                if(INA.isConversionReady()) {
                    current = abs(INA.getCurrent_mA());
                    currentBuffer[bufferIndex] = current;
                    timeBuffer[bufferIndex] = millis() - captureStart;
                    bufferIndex++;
                    
                    sumCurrent += current;
                    if(current > peakCurrent) peakCurrent = current;
                }
                delay(2);
            }
            
            // Análise rápida
            float avgCurrent = sumCurrent / bufferIndex;
            Serial.printf("  Média: %.1f mA, Pico: %.1f mA\n", avgCurrent, peakCurrent);
            
            // Aguardar fim da atividade
            while(abs(INA.getCurrent_mA()) > TRIGGER_THRESHOLD) {
                delay(10);
            }
            
            delay(1000);  // Pausa entre capturas
        }
        
        delay(50);
    }
    
    while(Serial.available()) Serial.read();
    Serial.printf("\n✅ Total de eventos capturados: %d\n", captureCount);
}

void energyStatistics() {
    Serial.println("\n⚡ ESTATÍSTICAS GLOBAIS DE ENERGIA");
    Serial.println("═══════════════════════════════════");
    
    if(measurementCount == 0) {
        Serial.println("Nenhuma medição acumulada ainda.");
        Serial.println("Execute monitores ou capturas primeiro.");
        return;
    }
    
    unsigned long totalTime = millis() - startTime;
    float hours = totalTime / 3600000.0;
    float avgPower = (totalEnergy / hours);  // mW
    
    Serial.printf("Tempo de operação: %.2f horas\n", hours);
    Serial.printf("Medições realizadas: %d\n", measurementCount);
    Serial.printf("Energia total consumida: %.4f mWh\n", totalEnergy);
    Serial.printf("Potência média: %.2f mW\n", avgPower);
    Serial.printf("Corrente média estimada: %.2f mA @ 3.3V\n", avgPower / 3.3);
    
    // Projeções
    Serial.println("\n📈 PROJEÇÕES:");
    Serial.printf("  Consumo em 1 hora: %.2f mWh\n", avgPower);
    Serial.printf("  Consumo em 24 horas: %.2f mWh\n", avgPower * 24);
    Serial.printf("  Consumo em 30 dias: %.2f Wh\n", avgPower * 24 * 30 / 1000);
    
    // Com bateria típica
    float batteryCapacity = 2000;  // mAh típica
    float batteryEnergy = batteryCapacity * 3.7;  // mWh (Li-Ion)
    float autonomy = batteryEnergy / avgPower;
    
    Serial.println("\n🔋 AUTONOMIA ESTIMADA:");
    Serial.printf("  Com bateria de %.0f mAh: %.1f horas\n", batteryCapacity, autonomy);
    Serial.printf("  Equivalente a: %.1f dias\n", autonomy / 24);
}

void systemInfo() {
    Serial.println("\n💻 INFORMAÇÕES DO SISTEMA");
    Serial.println("═════════════════════════");
    
    // Info do INA226
    uint16_t manufID = INA.getManufacturerID();
    uint16_t dieID = INA.getDieID();
    
    Serial.println("INA226:");
    Serial.printf("  Manufacturer ID: 0x%04X", manufID);
    Serial.println(manufID == 0x5449 ? " ✅ (Texas Instruments)" : " ❓");
    Serial.printf("  Die ID: 0x%04X", dieID);
    Serial.println(dieID == 0x2260 ? " ✅ (INA226)" : " ❓");
    Serial.printf("  Endereço I2C: 0x%02X\n", INA.getAddress());
    Serial.printf("  Shunt configurado: %.0f mΩ (R100)\n", SHUNT_RESISTANCE * 1000);
    Serial.printf("  Fator de correção: %s (%.3f)\n", 
                  applyCorrection ? "ATIVO" : "INATIVO", CORRECTION_FACTOR);
    Serial.printf("  Current LSB: %.4f mA\n", INA.getCurrentLSB_mA());
    
    // Estado atual
    Serial.println("\nEstado Atual:");
    Serial.printf("  Tensão: %.3f V\n", INA.getBusVoltage());
    Serial.printf("  Corrente bruta: %.2f mA\n", abs(INA.getCurrent_mA()));
    Serial.printf("  Corrente corrigida: %.2f mA\n", getCorrectedCurrent());
    Serial.printf("  Potência: %.2f mW\n", INA.getPower_mW());
    Serial.printf("  Shunt: %.3f mV\n", INA.getShuntVoltage_mV());
    Serial.printf("  Baseline: %.2f mA\n", baselineCurrent);
    
    // Modo de medição atual
    Serial.print("  Modo: ");
    switch(currentMode) {
        case MODE_PRECISION: Serial.println("PRECISÃO"); break;
        case MODE_FAST: Serial.println("RÁPIDO"); break;
        case MODE_BALANCED: Serial.println("BALANCEADO"); break;
    }
    Serial.printf("  Averaging: %d amostras\n", (1 << INA.getAverage()));
    
    // ESP32 Monitor
    Serial.println("\nESP32 Monitor:");
    Serial.printf("  Modelo: ESP32 WROOM-32D\n");
    Serial.printf("  I2C SDA: GPIO 21\n");
    Serial.printf("  I2C SCL: GPIO 22\n");
    Serial.printf("  Clock I2C: 400 kHz\n");
    
    // Memória disponível
    Serial.printf("  RAM livre: %d bytes\n", ESP.getFreeHeap());
    Serial.printf("  Maior bloco livre: %d bytes\n", ESP.getMaxAllocHeap());
}

void exportBufferData() {
    Serial.println("\n📤 EXPORTANDO DADOS DO BUFFER");
    Serial.println("═══════════════════════════════");
    
    if(bufferIndex == 0) {
        Serial.println("❌ Buffer vazio! Execute uma captura primeiro.");
        return;
    }
    
    Serial.printf("Exportando %d amostras...\n\n", bufferIndex);
    Serial.println("# INA226 ESP32C6 Monitoring Data");
    Serial.printf("# Shunt: %.1f mOhm\n", SHUNT_RESISTANCE * 1000);
    Serial.printf("# Baseline: %.2f mA\n", baselineCurrent);
    Serial.printf("# Samples: %d\n", bufferIndex);
    Serial.println("# Time(ms),Current(mA),Current_Net(mA)");
    
    for(int i = 0; i < bufferIndex; i++) {
        float netCurrent = currentBuffer[i] - baselineCurrent;
        Serial.printf("%lu,%.2f,%.2f\n", 
                     timeBuffer[i], currentBuffer[i], netCurrent);
    }
    
    Serial.println("\n✅ Dados exportados! Copie e salve como .csv");
}

void toggleCorrection() {
    applyCorrection = !applyCorrection;
    Serial.println("\n⚙️ FATOR DE CORREÇÃO");
    Serial.println("════════════════════════");
    if(applyCorrection) {
        Serial.printf("✅ Correção ATIVADA (fator: %.3f)\n", CORRECTION_FACTOR);
        Serial.println("   Compensando erro de +3.3% detectado na calibração");
    } else {
        Serial.println("❌ Correção DESATIVADA");
        Serial.println("   Usando valores brutos do INA226");
    }
    
    // Mostrar exemplo
    float rawCurrent = abs(INA.getCurrent_mA());
    float correctedCurrent = rawCurrent * CORRECTION_FACTOR;
    Serial.printf("\nExemplo atual:\n");
    Serial.printf("  Corrente bruta: %.2f mA\n", rawCurrent);
    Serial.printf("  Corrente corrigida: %.2f mA\n", correctedCurrent);
}

void loop() {
    // Processar comandos
    if(Serial.available()) {
        char cmd = toupper(Serial.read());
        while(Serial.available()) Serial.read();
        
        switch(cmd) {
            case 'B':
                measureBaseline();
                break;
            case 'V':
                testWithResistor();
                break;
            case 'M':
                monitorContinuous();
                break;
            case 'C':
                cryptoProfiling();
                break;
            case 'A':
                autoAnalysis();
                break;
            case 'E':
                energyStatistics();
                break;
            case 'T':
                testTimingPrecision();
                break;
            case 'S':
                configureMeasurementMode();
                break;
            case 'D':
                exportBufferData();
                break;
            case 'F':
                toggleCorrection();
                break;
            case 'R':
                resetMeasurements();
                break;
            case 'I':
                systemInfo();
                break;
            case '?':
            case 'H':
                printMenu();
                break;
            default:
                Serial.println("❓ Comando não reconhecido. Digite H para ajuda.");
        }
        
        Serial.println("\n════════════════════════════════════════");
        Serial.println("Comando concluído. Aguardando próximo...");
    }
    
    // Acumular energia em background
    static unsigned long lastEnergyUpdate = 0;
    if(millis() - lastEnergyUpdate > 100) {
        if(INA.isConversionReady()) {
            float current = abs(INA.getCurrent_mA());
            float voltage = INA.getBusVoltage();
            float power = current * voltage;
            
            // Integrar energia (100ms = 0.1s)
            totalEnergy += (power * 0.1) / 3600;  // mWh
            measurementCount++;
            lastEnergyUpdate = millis();
        }
    }
}

void testTimingPrecision() {
    Serial.println("\n⏱️ TESTE DE PRECISÃO TEMPORAL");
    Serial.println("════════════════════════════");
    Serial.println("Medindo taxa real de amostragem...\n");
    
    unsigned long testStart = millis();
    int samples = 0;
    
    // Teste por 5 segundos
    while(millis() - testStart < 5000) {
        if(INA.isConversionReady()) {
            INA.getCurrent_mA();  // Apenas ler para limpar o flag
            samples++;
        }
        delayMicroseconds(100);
    }
    
    float actualTime = (millis() - testStart) / 1000.0;
    float sampleRate = samples / actualTime;
    
    Serial.printf("Amostras coletadas: %d\n", samples);
    Serial.printf("Tempo real: %.2f segundos\n", actualTime);
    Serial.printf("Taxa de amostragem: %.1f Hz\n", sampleRate);
    
    // Tempo de conversão configurado
    float conversionTime = 1.1 * 2;  // Bus + Shunt em ms
    float theoreticalRate = 1000 / conversionTime;
    
    Serial.printf("Taxa teórica: %.1f Hz\n", theoreticalRate);
    Serial.printf("Eficiência: %.1f%%\n", (sampleRate / theoreticalRate) * 100);
    
    if(sampleRate > 400) {
        Serial.println("✅ Taxa adequada para captura de transientes");
    } else if(sampleRate > 100) {
        Serial.println("✅ Taxa adequada para monitoramento geral");
    } else {
        Serial.println("⚠️ Taxa baixa - verificar configuração I2C");
    }
}

void resetMeasurements() {
    startTime = millis();
    totalEnergy = 0;
    measurementCount = 0;
    bufferIndex = 0;
    Serial.println("✅ Todas as medições foram resetadas");
    Serial.println("   Baseline mantido: " + String(baselineCurrent) + " mA");
    Serial.println("   Use comando B para recalibrar baseline");
}