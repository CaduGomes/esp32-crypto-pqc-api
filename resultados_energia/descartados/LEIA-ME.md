# Runs descartados — 07/set/2026

Mantidos só para auditoria. **Não usar na tese.**

- `energia_20260907_160240_*` — estratificado, abortado aos ~13 min: eu havia
  trocado para N=10 uniforme por engano (ver abaixo).
- `energia_20260907_161533_*` — N=10 uniforme, abortado aos ~14 min. Foi um erro
  de premissa meu: assumi que o run da tese era o `energia_20260623_121452`
  (N=10), mas os gráficos do Cap. 4 consomem o `energia_20260624_085939`, que é
  ESTRATIFICADO. Ver `chapter_3.tex:154`.
- `energia_20260907_162949_*` — estratificado correto, mas **contaminado por
  brownout**. Às 19:22 o detector de subtensão disparou e o firmware reiniciou
  do config 1; a captura seguiu por mais 2h20 gravando uma segunda passada
  subalimentada. A parte VÁLIDA (antes das 19:22) foi extraída para
  `energia_20260907_162949valido_*`.

## Causa do brownout (medida pelo INA226)

Carga constante em ~39 mA o tempo todo, mas a tensão do trilho caiu:
16:29–19:14 estável em 3,402 V → 19:22 brownout → depois 3,20 V decaindo até
3,132 V às 21:29. Queda de 7% em 2 h com corrente constante = **a fonte está
degradando**, não é consumo de algoritmo. Verificar cabo/porta USB e o caminho
de alimentação através do shunt do INA226 antes do próximo run.
