# Autonomia de bateria — modelo de duty-cycle

Converte a energia por operação (mWh, medida por `analyze_energia.py` via E = P × t, método Lima 2025) em autonomia de bateria sob um perfil de uso periódico com deep sleep entre eventos.

Fonte: `energia_20260624_085939_resultado.csv`

## Autonomia por algoritmo

| Algoritmo | E ativa/evento (mWh) | E ativa/dia (mWh) | E sleep/dia (mWh) | E total/dia (mWh) | Autonomia (dias) | Autonomia (meses) |
|---|---:|---:|---:|---:|---:|---:|
| LIBOQS_FALCON_512 | 0.02020 | 29.0909 | 0.7852 | 29.8761 | 187.8 | 6.17 |
| LIBOQS_ML_DSA_44 | 0.02524 | 36.3398 | 0.7835 | 37.1234 | 151.1 | 4.96 |
| LIBOQS_ML_DSA_65 | 0.03952 | 56.9045 | 0.7788 | 57.6833 | 97.3 | 3.19 |
| LIBOQS_FALCON_1024 | 0.04071 | 58.6282 | 0.7780 | 59.4062 | 94.4 | 3.10 |
| LIBOQS_ML_DSA_87 | 0.05612 | 80.8171 | 0.7733 | 81.5904 | 68.8 | 2.26 |
| LIBOQS_SPHINCS_SHA2_128F | 0.20475 | 294.8328 | 0.7181 | 295.5509 | 19.0 | 0.62 |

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
