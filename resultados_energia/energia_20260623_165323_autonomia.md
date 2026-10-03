# Autonomia de bateria — modelo de duty-cycle

Converte a energia por operação (mWh, medida por `analyze_energia.py` via E = P × t, método Lima 2025) em autonomia de bateria sob um perfil de uso periódico com deep sleep entre eventos.

Fonte: `energia_20260623_165323_resultado.csv`

## Autonomia por algoritmo

| Algoritmo | E ativa/evento (mWh) | E ativa/dia (mWh) | E sleep/dia (mWh) | E total/dia (mWh) | Autonomia (dias) | Autonomia (meses) |
|---|---:|---:|---:|---:|---:|---:|
| LIBOQS_FALCON_512 | 0.01949 | 28.0642 | 0.7852 | 28.8494 | 194.5 | 6.39 |
| LIBOQS_ML_DSA_44 | 0.02852 | 41.0717 | 0.7823 | 41.8540 | 134.0 | 4.40 |
| LIBOQS_ML_DSA_65 | 0.03894 | 56.0722 | 0.7788 | 56.8510 | 98.7 | 3.24 |
| LIBOQS_FALCON_1024 | 0.03996 | 57.5453 | 0.7780 | 58.3232 | 96.2 | 3.16 |
| LIBOQS_ML_DSA_87 | 0.05611 | 80.7984 | 0.7731 | 81.5715 | 68.8 | 2.26 |
| LIBOQS_SPHINCS_SHA2_128F | 0.20275 | 291.9600 | 0.7180 | 292.6780 | 19.2 | 0.63 |

## Premissas

| Parâmetro | Valor | Unidade | Observação |
|---|---:|---|---|
| Operação ativa | sign | — | colunas `t_sign_us` / `E_sign_tot_mWh` |
| Eventos por dia | 1440 | eventos/dia | nº de assinaturas/dia (default 1440 = 1/min) |
| Capacidade da bateria | 2000 | mAh | célula nominal |
| Tensão nominal | 3.3 | V | capacidade (mWh) = mAh × V |
| Rendimento | 0.85 | — (fator <1) | eficiência do regulador/descarga aplicada à capacidade |
| Corrente em deep sleep | 10.0 | µA | PREMISSA: datasheet do ESP32-C6 ~7–15 µA em deep sleep; substitua por medição real se houver |
| Capacidade utilizável | 5610.00 | mWh | mAh × V × rendimento |
| Potência em deep sleep | 0.03300 | mW | deep_sleep_µA × tensão |
| Dias por mês | 30.44 | dias | 365.25 / 12 |

## Modelo

```
E_ativa_dia   = E_ativa_evento × eventos_por_dia
t_ativo_dia   = t_op × eventos_por_dia
t_sleep_dia   = 24 h − t_ativo_dia
E_sleep_dia   = (deep_sleep_µA × tensão) × t_sleep_dia
E_total_dia   = E_ativa_dia + E_sleep_dia
cap_utilizável = bateria_mAh × tensão × rendimento
autonomia_dias  = cap_utilizável / E_total_dia
autonomia_meses = autonomia_dias / 30.44
```

> Limitação: a energia ativa por evento usa a potência média da janela (método Lima); a energia de sleep é modelada por corrente nominal de datasheet, não medida. O modelo ignora overhead de wake-up/rádio.
