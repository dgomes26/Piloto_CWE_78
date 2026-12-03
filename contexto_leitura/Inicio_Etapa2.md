# Início da Etapa 2 do piloto CWE-78

Este resumo permite continuar o projeto numa nova conversa sem reabrir decisões já tomadas. As regras completas estão no Study Design de 30/11/2026 e no A2 v1.2; o estado, as evidências e as pendências estão no A1_Registro_Rastreabilidade.json, em inglês.

## Ponto de partida

Em 30/11/2026, Diego confirmou que a Etapa 2 ainda não começou. Essa informação é uma declaração do operador, não uma auditoria independente das atividades. Esta revisão documental não executou Kura, não iniciou K1 e não criou candidatos, controlos ou A5.

O baseline é Eclipse Kura `KURA_5.6.2_RELEASE`, commit `42ecc87c4dca3e4e11d4181493506d822f92aa6f`, profile `generic-x86_64`, JDK 8u412-b08, Maven 3.9.6 e Tycho 1.7.0. O environment hash permanece `60459293085378b85021fb26a8066b8ecd8c059175f6c440d15a01a9a2a11a0a`.

A série oficial B0 foi equivalente em 3/3 execuções: cada uma tem 366 relatórios, 5.402 registos de teste, 5.393 aprovados, 9 skipped e zero falhas/erros. Gate A PASS foi registado pelo operador. Esses resultados são herdados dos relatórios preservados; não foram reexecutados nesta consolidação. A1 selado, ambiente, políticas e documentos usados nos B0 permanecem históricos e imutáveis.

## Decisões que continuam em vigor

- Tier T-A: ator remoto não autenticado; sem fallback T-B.
- K1–K8 são architecture-first e produzem A3. A sobreposição da Ficha, a adjudicação de aplicabilidade, A4 e Gate B pertencem à Etapa 3, K9–K10.
- Não existe prazo global obrigatório. Datas de Diego/Jéssica são planeamento; sessões, esforço ativo, esperas e motivos são registados.
- O catálogo inclui sink, proteção e contexto de entrada, inclusive origens internas e ausência de proteção. Subcontextos só por diferença arquitetural demonstrada; `UNKNOWN` não equivale a `ABSENT_DEMONSTRATED`.
- A lista concreta e os seus IDs, cobertura, ordem e hash são fixados depois de K1–K8 e antes de K9. O tratamento é o primeiro `APPLICABLE` com prefixo resolvido e Gate B completo.
- N1/PTC1, N2/PTC3 e N3/PTC4 são três registos reais distintos. Prioridade para uma única PTC falsa; fallback exige cobertura da categoria. Atribuição conjunta determinística na ordem N1 → N2 → N3, preservando a possibilidade de completar o trio.
- Marco e Fernando fazem revisão independente antes da adjudicação. Diego e Jéssica produzem o catálogo/A3/A4; não contam como dois rótulos independentes de Gate B.
- Depois de A5 não há substituição silenciosa de tratamento/controlos nem reposição de chamadas. Correções de ground truth têm as consequências prospetivas descritas no Study Design §9.6.
- `τ(g)=1` nas quatro classes; V2, V5 e V7 são verificações distintas. A2 v1.2 mantém a régua e as regras V2 já explicitadas em v1.1.
- A geração posterior terá 24 slots, zero chamadas adicionais/retries LLM e no máximo dois ciclos `REVISE_BASELINE`. O apoio nesta conversa não constitui uma chamada experimental.

## Entrada na Etapa 2

As regras documentais estão consolidadas; isso não transforma evidências pendentes em comprovadas. O A1 ainda distingue: identificação histórica dos documentos gerais, rastreabilidade R2, recuperação dos relatórios de composição e disposições por linha, ratificação do Gate A e prova externa da vigência das revisões. Não presumir que a referência OSF antiga já contém os novos hashes ou que a ratificação de Marco foi recebida.

A sequência revista permite trabalho estático depois do registo da revisão e da resolução ou disposição explícita das condições de entrada aplicáveis. Introspeção runtime do profile e witnesses dependem da prova ativa suplementar de isolamento; controles Docker capturados, `ARGV_BLOCKED` e falha preparatória S3 não substituem essa prova. O ensaio diagnóstico tem plano e critérios próprios em Study Design §7.3.

Começar pelo K1: localizar os materiais preservados e construir a relação `repository → distribution → installed`, distinguindo composição declarada, conteúdo produzido e estado efetivamente observado. Recuperar primeiro inventários/relatórios existentes e verificar os hashes; não repetir B0 apenas para obter documentos nem inferir bundles ativos/reachable a partir do sucesso do build.

## Mensagem sugerida para a nova conversa

> Vamos iniciar a Etapa 2 do piloto CWE-78 no Eclipse Kura. Utilize o Study Design de 30/11/2026, o A2 v1.2 e o A1_Registro_Rastreabilidade.json atualizados. A Etapa 2 ainda não começou. Comece pela verificação das condições de entrada e pelo plano concreto de K1, usando as evidências existentes e mantendo K1–K8 architecture-first. Preserve o baseline e os B0; não inicie introspeção runtime antes de resolver a prova suplementar de isolamento. Leia primeiro este resumo e os documentos atuais do projeto.
