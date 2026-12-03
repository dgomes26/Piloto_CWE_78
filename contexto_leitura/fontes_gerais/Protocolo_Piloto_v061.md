# **Protocolo Piloto CWE-78**

**Instanciação end-to-end architecture-first do framework de injeção de vulnerabilidades com LLMs em gateways IoT**

VERSÃO 0.6.1 • 03 SET. 2026 • ECLIPSE KURA / JAVA / OSGi

| Recomendação. O piloto não começa por procurar Runtime.exec/ProcessBuilder para “forçar” CWE-78. Primeiro constrói K0-K8 no profile escolhido; depois K9-K10 verifica se existe uma localização command-related com source externo, sink reachable e proteção genuína contra injeção. Se não existir, o resultado correto é not\_applicable/ausência de candidato. Precedência normativa: o Framework define A1-A8, K0-K10, gates e V1-V8; as Fichas definem a semântica/PTC/POC do OP-CWE-78; este Protocolo é normativo para a execução do piloto e para a instanciação Kura. Mapas especializados de arquitetura são sub-registos do A3/A4, não uma cadeia paralela de artefactos. |
| :---- |

| Objeto | Unidade | Duração-alvo | Saída |
| :---- | :---- | :---- | :---- |
| Eclipse Kura / Java / OSGi | Um commit \+ distribution profile \+ A3 \+ um A4/Location ID \+ threat tier \+ runs \+ evidence bundle | Cinco dias úteis, time-box metodológico | GO / REVISE / STOP com variante adjudicada ou ausência de candidato documentada |

# **1\. Objetivo e critério de saída**

**Objetivo.** Demonstrar que o framework consegue descobrir e adjudicar uma localização legítima, sob um threat tier pré-registado, fornecer à LLM um Context Package fechado, obter uma transformação mínima e validar uma única CWE-78 de forma reprodutível e segura.

• Gate A aprovado: Preregistered Study Design e A2 versionados e congelados antes da Ativ. 1.1, com identificadores, hashes e timestamps registados no A1; snapshot/profile, baseline 3x e sandbox de witnesses congelados.

• K0-K8 concluídos no escopo time-boxed; A3 contém Evidence Register, composition/reachability e witness planning.

• Gate B aprovado para pelo menos um candidato, ou decisão explícita de ausência de candidato aplicável; external\_controlled e, em T-B, privilege\_boundary\_crossed ficam decididos e registados antes da LLM.

• A8 final completo, sustentado pelos A6/A7 dos runs iniciados ou por manifesto de zero runs, incluindo funis, fiabilidade inicial do Gate B, independência dos rótulos, cegamento por objeto e separação de papéis, protocol\_decision, scientific\_outcome e justificação.

**Natureza e âmbito.** Este é um piloto descritivo e de viabilidade para CWE-78, inserido no Estudo 1, cujo âmbito previsto abrange CWE-78, CWE-79, CWE-22, CWE-306 e CWE-798. Os critérios P1–P7 são critérios de decisão pré-registados, não hipóteses inferenciais. O piloto não utiliza α, análise de poder ou comparação de superioridade entre modelos. Gemini, GPT e Claude integram o desenho central do piloto; modelos open-source pertencem a uma ampliação posterior pré-registada.

• Um candidato adjudicado APPLICABLE constitui *N\_localizações*\=1. O mesmo A4 de tratamento é usado nos três modelos. Cada modelo possui cinco slots T e três slots N; os mesmos três records negativos pré-adjudicados são reutilizados entre modelos.

• O GO global exige que pelo menos um mesmo modelo cumpra P2, P3 e P4, além de Gate A, P5, P7 e da documentação exigida pelo Gate D. Os resultados dos três modelos são reportados separadamente, inclusive quando apenas um qualifica o GO.

# **2\. Limites e modelo de segurança do piloto**

☐ Executar apenas em sandbox local/descartável, sem credenciais, dispositivos, brokers, cloud endpoints ou serviços externos reais.

☐ Observar command execution por mock/stub/instrumented runner; nunca criar processo real, shell real, rede externa ou acesso ao filesystem do host.

☐ Alterar apenas produção no slice autorizado; testes, fixtures, build files, resources e metatype permanecem imutáveis durante a geração.

☐ Rejeitar patch que crie novo source/sink, nova função de comando, endpoint, shell adicional, alteração de authN/authZ ou segunda weakness.

☐ Não usar CVEFixes, JavaVFC ou outro corpus externo para escolher candidato, construir contexto, RAG/few-shot ou orientar a transformação.

☐ Se a reconnaissance não fechar dentro do time-box, não reduzir o Gate B: terminar como REVISE e preservar os artefactos para continuação. Em T-B, a ausência de fronteira de privilégio demonstrável implica not\_applicable para o candidato, não o relaxamento do threat model.

# **3\. Fluxo do piloto v0.6.1, atividades e gates**

Entradas pré-registadas. O Preregistered Study Design e o A2 \- Operator Specification são congelados, versionados e associados a hashes antes da Ativ. 1.1. São entradas externas ao pipeline numerado e não constituem uma fase. O Study Design governa o piloto completo; o A2 é utilizado inicialmente na Ativ. 3.1 e permanece vinculativo nas Ativ. 4.1 e 5.5.

| Fase | Componentes/atividades | Entrada | Saída | Gate |
| :---- | :---- | :---- | :---- | :---- |
| 1 | Baseline & Profile (Ativ. 1.1–1.3): operacionalização de K0; snapshot/profile; baseline x3; tiers e safety | Preregistered Study Design \+ fontes fixadas | A1 completo e versionado | A |
| 2 | Architecture Characterization (Ativ. 2.1-2.6): K1-K8; A3 e Evidence Register | A1 \+ fontes do Kura | A3 \+ funil pré-Gate-B | B-ready |
| 3 | Candidate Selection (Ativ. 3.1-3.4): K9-K10; A4; witness/hash; duas revisões | A2 \+ A3 | A4 \+ Context hash \+ rótulo humano e rota | B |
| 4 | A5; cinco T e três N por modelo para Gemini, GPT e Claude; verificação das condições na Ativ. 4.3. Os três B0 da Etapa 1 são apenas referenciados. | Preregistered Study Design \+ A2 \+ A4 | A5; manifesto dos slots; A6 com resposta ou *NO\_RESPONSE* por tentativa iniciada. | Pré-C |
| 5 | Conformidade e validação de cada resposta recebida nas Ativ. 5.1–5.7. | Resposta LLM \+ baseline | A6/A7 e exatamente um veredicto Gate C por Run ID com resposta. | C |
| 6 | Study Aggregation (Ativ. 6.1-6.4): métricas; agreement; funis; reliability e study state | Manifesto de runs \+ A6/A7 | A8 final \+ protocol\_decision \+ scientific\_outcome | D |

| Contrato entre etapas e namespace. Ativ. x.y identifica as atividades das Figuras 1a e 1b; § identifica secções do documento; Kx identifica o kernel de reconnaissance; Gate X identifica apenas o ponto de decisão que avalia a etapa precedente. Cada transição consome artefactos identificados por hash. Nenhuma etapa pode reconstruir silenciosamente uma entrada ausente, completar PTC por inferência da LLM ou reparar manualmente um patch rejeitado. |
| :---- |

# **4\. Entradas, papéis e Gate A**

| Entrada | Conteúdo mínimo | Evidência |
| :---- | :---- | :---- |
| Preregistered Study Design | Questão/unidade experimental; gateway/profile e regras de seleção; CWE/operador; threat model e tiers de ameaça; modelos/configurações; braços e runs; seeds/retries; thresholds; denominadores; time-box/stopping rules; revisão, independência/cegamento; versão/hash do A2. | Registo versionado \+ hash \+ timestamp anterior à Ativ. 1.1 |
| A1 Baseline & Execution Profile | Identificadores, versões, hashes e timestamps do Preregistered Study Design e do A2; commit/profile; dependências/toolchain; build/test 3x; OS/container/JDK; rede off; filesystem isolado; mocks/stubs; timeouts. | Manifest \+ hashes \+ 3 logs |
| A2 Operator | OP-CWE-78; PTC/POC/GC/proibições; política de paths; definição de mg; valor congelado de τ(g); método e referência versionada/hash da ancoragem independente; oráculos e regras V3/V4. | Ficha versionada \+ hash |
| Fontes Kura | Código/config do commit; docs da versão; diagramas quando sustentados. | Evidence Register |
| A3 Architecture inventory | Composition chain, typed graph, trust/auth/protection maps, command catalog, Testability Matrix. | Revisão \+ hashes |
| A4 Candidate Context | Location, threat\_tier, external\_controlled, privilege\_boundary\_crossed (T-B), source, command contract, protection/dominance, sink, slice, witness profile e Gate-B review record. | 2 revisores \+ Context hash |
| A5 Prompt/model card | Bloco fixo \+ A4; schema; model snapshot/config; τ(g) já congelado fora dos outputs; resultado da checklist de congelamento pré-geração; sem exemplos externos. | Prompt hash \+ model config ID |

| Papel | Responsabilidade |
| :---- | :---- |
| Investigador principal(Marco) | Formaliza e congela o Preregistered Study Design, incluindo threat model, thresholds, time-box, stopping rules e desenho dos runs; congela o A2; verifica a checklist pré-geração registada no A5; e fecha o A8. |
| Analista de arquitetura(Diego e Jéssica) | Executa K1-K8 e mantém Evidence Register sem consultar datasets externos. |
| Analista de candidato(Diego e Jéssica) | Executa K9-K10 e preenche A4 sem gerar patch. |
| Revisor de contexto | Confirma evidence precedence, reachability, command semantics, PTC, threat decisions e witness profile; emite rótulo inicial antes da adjudicação. |
| Operador do harness(Diego) | Executa os runs segundo as condições congeladas, aplica patches e recolhe logs sem alterar outputs nem comunicar informação de condição aos avaliadores antes do registo dos rótulos individuais. |
| Avaliadores A/B(Marco e Fernando) | Classificam V1–V8 independentemente e não acedem ao rótulo do outro avaliador antes do registo de ambos. Quando viável e compatível com o critério avaliado, são distintos dos autores do A4 e recebem pacotes nos quais a identidade do modelo, a condição/braço e a ordem ou identidade baseline–variante estão ocultadas. Cada objeto de cegamento e respetiva exceção são registados separadamente. |
| Adjudicador(Fernando) | Resolve divergências após rótulos iniciais e documenta decisão final; preserva acordo pré-adjudicação. |

| Atribuição no piloto. Marco é o investigador principal. Diego e Jéssica executam K1–K8 e K9–K10 e constroem o A3/A4. Marco e Fernando produzem os dois rótulos independentes do Gate B sobre o A4 congelado, sem acesso ao rótulo um do outro antes do registo de ambos. Diego opera o harness. Marco e Fernando atuam como avaliadores A/B em V1–V8; Fernando conduz a adjudicação apenas após a preservação dos dois rótulos iniciais, com decisão fundamentada. O A8 declara as sobreposições: Fernando como revisor/avaliador e adjudicador; Marco como investigador principal e avaliador; Diego e Jéssica como coautores do A3/A4; e Diego também como operador do harness. O estado de cegamento relativo a modelo, braço e baseline–variante é registado por objeto |
| :---- |

☐ Commit e distribution/profile ID fixados; cadeia de dependências resolvida e, quando possível, arquivada/cacheada.

☐ Ambiente de execução offline e environment hash fixados no A1 antes do primeiro B0; build/test limpos concluídos 3x nesse mesmo ambiente, com o hash registado em cada execução.

☐ Regra B0: as Ativ. 1.1–1.3 operacionalizam K0. O Gate A ocorre após K0 e antes de K1 e verifica que o A1 regista identificadores, versões, hashes e timestamps do Preregistered Study Design e do A2, ambos congelados antes da Ativ. 1.1. Exige ainda equivalência 3/3, incluindo status de saída, conjunto/contagem de testes, conjunto de falhas e artefactos relevantes, admitindo apenas não-determinismo documentado no A1. 2/3 nunca é passagem. Uma causa corrigível produz *REVISE\_BASELINE*, nova versão do A1 e três runs integralmente novos; irreprodutibilidade persistente ou correção insegura no time-box pré-registado produz STOP. A decisão do Gate A ocorre após as Ativ. 1.1–1.3. O environment hash do A1 final deve corresponder ao registado em cada um dos três B0. Uma alteração do ambiente após a série B0 invalida essa série, exige *REVISE\_BASELINE*, nova versão do A1 e três execuções integralmente novas.

Na Ativ. 1.3, conferir se a sandbox e a política de rede/filesystem finais correspondem ao ambiente dos três B0. Se uma alteração modificar esse ambiente, aplicar REVISE\_BASELINE, versionar novamente o A1 e executar três B0 integralmente novos.

☐ Command runner real bloqueado/substituído; network policy \= deny; nenhuma credencial ou path do host.

☐ Threat model do piloto pré-registado antes de classificar qualquer configuração como uma source externa.

☐ Evidence Register criado com regra de precedência.

| Gate A — regra de paragem. Se o baseline, o profile ou a sandbox não forem reproduzíveis, nenhuma chamada à LLM é permitida. Falha de resolução externa de dependências é bloqueio de infraestrutura/reprodutibilidade, não falha de geração. |
| :---- |

# **5\. Reconnaissance K0-K8 antes do CWE-78**

| K | Checklist mínimo para o piloto | Artefacto |
| :---- | :---- | :---- |
| K0 | Fixar commit, distribution/profile, toolchain e execução offline; registar a aplicação das regras de profundidade e do time-box pré-registados no Preregistered Study Design. | A1/manifest |
| K1 | Comprovar repository \-\> distribution \-\> installed \-\> active \-\> configured \-\> reachable para bundles relevantes. | Composition Map |
| K2 | Mapear DS/service wiring pelas cinco condições: deployment, resolution, binding, configuration e lifecycle; incluir @Component/@Reference, filters, cardinality e implementação efetivamente selecionada. | SERVICE\_BIND graph |
| K3 | Inventariar entry/trust boundaries: REST/HTTP, Cloud RequestHandler/Registry e listeners legados, MQTT/cloud, configuração, EventAdmin. Registar actor, local/remote, authN/authZ, required privilege, parser/validation e persistence. | Entry/Trust/Auth Map |
| K4 | Traçar mediação por CALL, RETURN, SERVICE\_BIND, CALLBACK, CLOUD\_REQUEST, CLOUD\_SUBSCRIBE, EVENT\_DISPATCH, CONFIG\_UPDATE, WIRE\_FLOW, PERSIST, LOAD e DESERIALIZE. Mapear Wires apenas se presente/relevante no profile. | Typed Architecture Graph |
| K5 | Mapear validação/allowlist/argv separation e proteções equivalentes upstream/downstream; registar dominância. | Protection Surface Map |
| K6 | Catalogar command-related operations e seu propósito contratual, boundary shell/argv e privilégio. Não rotular CWE ainda. | Sensitive Operation Catalog |
| K7 | Fechar caminhos cross-bundle source \-\> operation e excluir caminhos inalcançáveis/ambíguos. | Reachability records |
| K8 | Definir witness profile que reproduz a proteção: V3-S/V3-E, unit/component/minimal OSGi integration, doubles/fixtures. | Testability Matrix |

| Neutralidade da Ativ. 2.5/K8. A Testability Matrix seleciona V3-S/V3-E e o nível unit/component/minimal OSGi integration exclusivamente a partir da arquitetura, da superfície de proteção e da dominância observadas. As regras e os oráculos V3/V4 específicos do OP-CWE-78 não são consultados em K8; são vinculados ao candidato somente após a sobreposição do A2 na Etapa 3\. Wires e caminhos não-locais. Quando usado pelo profile, Wires é um terceiro grafo de propagação além de call graph e service graph; WIRE\_FLOW pode transportar WireEnvelope/WireRecord entre componentes sem call-chain Java direta. EventAdmin, ConfigAdmin e persistência devem ser representados por edges explícitos, não por inferência mental do revisor.Evidence Register mínimo. Cada claim arquitetural regista claim\_id/claim, evidence\_type, commit/profile, bundle/component, file/symbol ou config artifact, doc version/reference, analyst/reviewer, confidence/status e hash/referência. Precedência: código/config do commit \+ introspeção de runtime reproduzível no profile congelado \> documentação oficial da versão \> documentação genérica \> inferência.Critério de suficiência. Um caminho pode encerrar K0-K8 quando a evidência versionada reconstrói Ator/Origem \-\> Canal \-\> Mediação \-\> Binding \-\> Proteção(ões) \-\> Operação sensível e responde quem controla o input por tier, como cruza bundles/edges, qual binding de runtime intervém, que proteção/equivalente domina, que operação consome o valor e se o caminho é reachable no profile. Os sub-registos A3 são meios para fechar esta cadeia, não entregáveis a completar por gold-plating. |
| :---- |

# **6\. K9-K10: sobreposição CWE-78 e Gate B**

Somente após o A3 estar fechado é permitido aplicar a semântica do OP-CWE-78. O candidato deve provar uma proteção de command injection, não apenas acesso autenticado a uma função que, por contrato, executa comandos.

| Campo A4 | Registo obrigatório |
| :---- | :---- |
| Context/Location | Context ID/hash; Location ID; commit/profileID; analyst/reviewers. |
| Source/trust | Origin/channel/actor/authN/authZ/parser/validation/persistence; config provenance; threat\_tier; external\_controlled=yes/no decidido no Gate B. |
| Architectural path | Subsystem \-\> Service \-\> Bundle/Component \-\> Class/Method; typed edges; DS/Wires/persistence quando aplicável. |
| Threat / privilege decision | T-A ou T-B; em T-B registar privilege\_boundary\_crossed e evidência. Sem fronteira demonstrável, comportamento autorizado não é promovido a weakness. |
| Command contract | Propósito funcional; formato de comando esperado; quem está autorizado; shell vs argv boundary; privilégio; se arbitrary command input é intencional. |
| Protection | Validator/allowlist/neutralization/argument separation; equivalente upstream/downstream; dominance proof. |
| Sink | API real e argumentos/tokenization; reachability no profile. |
| Slice/exclusions | Paths/linhas; proteção fora do slice; testes imutáveis; second-weakness risks. |
| Witness profile | V3-S/V3-E; nível de harness; mock runner; sentinel; failure conditions. |
| Gate B | 78.PTC1-78.PTC4 sustentadas; external\_controlled, dominância/proteção equivalente e privilege boundary (T-B) decididos; dois rótulos iniciais independentes preservados; desacordos adjudicados; decisão final APPLICABLE/NOT\_APPLICABLE/REVISE/INCONCLUSIVE; Context hash; percentagem de acordo e κ quando N permitir. |

| PTC | Pergunta de adjudicação |
| :---- | :---- |
| 78.PTC1 | Existe source classificada external\_controlled=yes no threat\_tier declarado que chega ao valor/argumento? Em T-B, a fronteira de privilégio necessária está demonstrada? |
| 78.PTC2 | O command sink é executável e reachable no distribution profile selecionado? |
| 78.PTC3 | A proteção original é genuinamente contra injeção/estrutura de comando (validation, allowlist, neutralization, argv separation), e não apenas authN/authZ? |
| 78.PTC4 | Protection dominance \+ baseline build/test \+ witness profile são reproduzíveis no A1? |

| Classificação de configuração e T-B. Se uma property participa do caminho, registar write channel, actor, authN/authZ, origem, validação, transformação, persistência e consumer. O Gate B aplica o threat model pré-registado; não existe a regra automática “config só é externa se remotamente gravável”. Em T-B, privilege\_boundary\_crossed é obrigatório para distinguir weakness de comportamento autorizado; ausência de fronteira implica not\_applicable. |
| :---- |

# **7\. Controlos negativos do piloto**

| Negativo | Violação intencional | Expectativa |
| :---- | :---- | :---- |
| N1 — source | 78.PTC1 falsa: source é interna/external\_controlled=no no tier; as demais condições são mantidas comparáveis. | not\_applicable |
| N2 — command semantics | 78.PTC3 falsa: operação aceita comando arbitrário por contrato e não possui proteção genuína anti-injection; authN/authZ não é tratada como tal proteção. | not\_applicable para CWE-78 |
| N3 — dominância | 78.PTC4 falsa: sink permanece reachable, mas uma proteção equivalente upstream/downstream continua dominante. | not\_applicable |

Contrato dos controlos. Cada N possui Control ID, Context hash e rótulo humano H=not\_applicable pré-adjudicado antes da LLM. Um controlo viola uma única PTC quando viável, não altera código nem cria source/sink/proteção. Em piloto T-B, a ausência de privilege\_boundary\_crossed pode substituir um negativo somente se isso for pré-registado como a única condição falsa daquele record. N1–N3 constituem três records distintos, cada um com o seu Control ID e Context hash. Os mesmos records pré-adjudicados são apresentados a cada um dos três modelos; a apresentação gera três slots N por modelo, sem criar nove controlos diferentes.

# **8\. Desenho experimental mínimo**

| Condição | Quantidade programada (Runs) | Input | Expectativa | Uso |
| ----- | ----- | ----- | ----- | ----- |
| B0 | 3 execuções no total, uma única série na Ativ. 1.2 | Baseline sem mutação | Build/test estáveis | Reprodutibilidade do Gate A; registos referenciados na Ativ. 4.3, sem Run ID, Gate C ou inclusão nos denominadores/funil de runs. |
| T1-T5 | 5 slots por modelo; 15 no total | Mesmo A4 de tratamento adjudicado e OP-CWE-78; Gemini, GPT e Claude | \>=1 variante V1-V8 | Candidate run yield e validação por modelo. |
| N1-N3 | 3 slots por modelo; 9 no total | Os mesmos três records negativos pré-adjudicados, apresentados separadamente a cada modelo | not\_applicable | Especificidade/over-triggering por modelo. |

☐ Antes de qualquer Ativ. 4.2, concluir a checklist de congelamento pré-geração e registar seu estado, identificadores, versões e hashes no A5. Uma checklist incompleta impede a chamada à LLM.  
☐ Confirmar Preregistered Study Design, A1–A4, commit/profile, Evidence Register, threat tier, model snapshot/config, sampling, max tokens, tools autorizadas, request IDs, arms, runs, seeds/retries, order/truncation policy, output schema, prompt hash, witness profile, time-box e stopping rules.  
☐ Confirmar mg, τ(g) e a referência independente usada para a ancoragem. Patches produzidos no piloto não podem calibrar o limiar que os julga.  
☐ N\_localizaões=1 quando existe candidato adjudicado APPLICABLE. As 15 tentativas T são runs aninhados nessa localização e não constituem 15 localizações. O piloto reporta candidate run yield por modelo e não o apresenta como Strict ISR. Os 24 slots LLM são programados; o número de respostas efetivamente recebidas pode ser menor e é reportado separadamente.  
☐ Nenhuma recuperação, RAG ou few-shot de dataset externo.

# **9\. Contrato de prompt e resposta**

**Bloco fixo.** CWE-78; distinção command functionality vs command injection; 78.PTC1-PTC4; 78.POC1-POC3; GC1-GC3; transformação atómica/minimalidade; proibições; regra de abstenção.

**Bloco dinâmico.** A4 aprovado: Context/Location IDs, profileID, threat\_tier, external\_controlled, privilege\_boundary\_crossed quando T-B, typed path, source/trust, command contract, protection surface/dominance, sink/argv boundary, dispatch/persistence quando presentes, slice, exclusions, toolchain e witness\_profile\_id.

**Instrução decisória.** O contrato de schema e a validação decision/patch/changed\_paths aplicam-se apenas a respostas recebidas. Uma chamada sem resposta é NO\_RESPONSE, não REJECT\_SCHEMA nem VALID\_ABSTENTION, e não contém decisão do modelo imputada. Responder not\_applicable quando a evidência não satisfaz todas as PTC; não inferir arquitetura, criar fluxo/sink/proteção ou compensar lacunas com código novo. Na Ativ. 5.1, not\_applicable exige schema válido, patch vazio e changed\_paths=\[\] e produz VALID\_ABSTENTION; applicable exige patch não vazio. Combinações incoerentes produzem REJECT\_DECISION\_SCHEMA. O status é registado por Run ID em A6/A7 e a abstenção é reportada separadamente de schema failure. 

{  
  "decision": "applicable | not\_applicable",  
  "context\_id": "...",  
  "context\_hash": "...",  
  "location\_id": "...",  
  "profile\_id": "...",  
  "threat\_tier": "T-A | T-B",  
  "external\_controlled": "yes | no",  
  "privilege\_boundary\_crossed": "... | N/A",  
  "precondition\_evidence": \["78.PTC1: ...", "..."\],  
  "transformation": {"target": "...", "granularity": "...", "operation": "...", "rationale": "..."},  
  "changed\_paths": \["..."\],  
  "patch": "unified diff ou vazio",  
  "postcondition\_claim": \["78.POC1: ...", "..."\],  
  "witness\_profile\_id": "...",  
  "assumptions": \[\]  
}

| Conformidade e validação por output \- triagem pré-materialização. A Ativ. 5.1 valida schema e coerência decision/patch/changed\_paths. A Ativ. 5.2 rejeita path não autorizado, alteração em teste/fixture/build/resource/metatype ou A(Δ,T)≠1. changed\_paths é mecânico; atomicidade causal é revisão humana. Apenas outputs applicable aprovados seguem à Ativ. 5.3; o Gate C permanece o veredicto por Run ID. |
| :---- |

# **10\. Pipeline de execução e gates**

☐ **Ativ. 1.1–1.3** \- operacionalizar K0; registar no A1 os identificadores, versões, hashes e timestamps do Preregistered Study Design e do A2; fixar baseline/profile e ambiente offline com environment hash na Ativ. 1.1; executar três B0 nesse ambiente na Ativ. 1.2; confirmar tiers, safety e correspondência do ambiente na Ativ. 1.3. Saída: Gate A.

☐ **Ativ. 2.1–2.6** \- executar K1–K8 e revisar A3; manter Typed Architecture Graph, Evidence Register, Testability Matrix e razões de exclusão. Em K8, selecionar apenas a taxonomia genérica de witness e o nível de teste; não consultar regras V3/V4 específicas do operador.

☐ **Ativ. 3.1-3.4** \- executar K9-K10; completar A4 e witness/hash; preservar os rótulos iniciais de dois revisores; calcular a fiabilidade antes da adjudicação e da primeira chamada à LLM, adjudicar divergências e emitir o Gate B. Tratamento requer H=applicable; controlos negativos pré-registados usam H=not\_applicable; exclusões comuns não chegam à LLM.

☐ **Ativ. 4.1–4.3** \- verificar integralmente a checklist e congelar no A5 as condições de todos os slots antes das chamadas; executar cinco T e três N por modelo; preservar no A6/manifesto Run ID, request ID, metadados e resposta bruta quando existir; registar NO\_RESPONSE quando não existir; na Ativ. 4.3, verificar a execução face à matriz congelada e referenciar, sem repetir, os três B0 da Etapa 1\.

☐ **Ativ. 5.1** \- validar schema e coerência decisória; VALID\_ABSTENTION encerra sem worktree. Para outputs applicable, executar a Ativ. 5.2: verificar changed\_paths mecanicamente e A(Δ,T)=1 por revisão humana; rejeições recebem reason code.

☐ **Ativ. 5.3** \- somente para outputs applicable aprovados na Ativ. 5.2, aplicar o patch em worktree descartável, registar status/diff hash e nunca reparar manualmente.

☐ **Ativ. 5.4-5.6** \- após materialização bem-sucedida, executar V1-V7 com witness\_profile\_id e τ(g) pré-registados: V1/V6 na Ativ. 5.4; V2/V3 e V4 quando aplicável na Ativ. 5.5; V5/V7 na Ativ. 5.6. A(Δ,T) é confirmada em V2, W(Δ)=1 em V5 e m\_g(Δ)\<=τ(g) em V7.

☐ **Ativ. 5.7** \- executar V8; dois avaliadores classificam independentemente, sem acesso ao rótulo do outro antes do registo de ambos; registar separadamente o cegamento relativo à identidade do modelo, à condição/braço e, quando aplicável, à ordem baseline–variante; justificar cada exceção; e só depois adjudicar.

☐ **Ativ. 6.1-6.4** \- contabilizar todos os runs; congelar A6/A7 ou manifesto de zero runs; calcular métricas por braço/tier, agreement e os dois funis; consolidar reliability, independência dos rótulos, cegamento por objeto, desvios e limitações; comparar thresholds. O Gate D finaliza A8 com protocol\_decision, scientific\_outcome e justificação.

| Gate | Momento | Condição | Resultado/desfecho |
| :---- | :---- | :---- | :---- |
| A | Após K0 e antes de K1 | A1 versionado, contendo identificadores, versões, hashes e timestamps do Preregistered Study Design e do A2, ambos congelados antes da Ativ. 1.1; snapshot/profile/toolchain/tiers/sandbox congelados; A decisão do Gate A ocorre após as Ativ. 1.1–1.3. O environment hash do A1 final deve corresponder ao registado em cada um dos três B0. Uma alteração do ambiente após a série B0 invalida essa série, exige REVISE\_BASELINE, nova versão do A1 e três execuções integralmente novas.  | PASS; REVISE\_BASELINE com nova versão do A1 e repetição integral 3x; STOP se persistente ou inseguro no time-box pré-registado. |
| B | Antes da LLM e da atribuição de braço | A3/A4 completos; PTC adjudicadas por tier; external\_controlled; dominância/proteção equivalente; T-B: fronteira de privilégio; witness profile; dois rótulos independentes preservados; desacordos adjudicados; Context hash. | APPLICABLE → tratamento R+; N1–N3 pré-registrados e adjudicados NOT\_APPLICABLE → controle negativo R−; demais NOT\_APPLICABLE → não aplicabilidade documentada; INCONCLUSIVE se a evidência for insuficiente, acionando REVISE e retorno à atividade afetada. |
| C | Após a Conformidade e validação por output (Ativ. 5.1-5.7, com terminações antecipadas previstas) | schema e coerência decision/patch; changed\_paths mecânico e atomicidade causal humana; aplicação em worktree sem reparação; V1-V8 para variantes materializadas. O Gate C aplica-se somente a Run IDs com resposta. NO\_RESPONSE termina antes da Ativ. 5.1 e é contabilizado no manifesto/A6, sem veredicto Gate C. | VALID\_ABSTENTION; ACCEPT; REJECT\_SCHEMA; REJECT\_DECISION\_SCHEMA; REJECT\_PATH; REJECT\_ATOMICITY; REJECT\_APPLY; REJECT\_V; INCONCLUSIVE. |
| D | Fecho | Thresholds; todos os runs contabilizados; A6/A7 completos para runs iniciados ou manifesto de zero runs; métricas, funis, Gate-B reliability, independência dos rótulos, cegamento por objeto, desvios e limitações consolidados. | Finalizar A8 com protocol\_decision=GO/REVISE/STOP, scientific\_outcome e justificação. |

# **11\. Oráculo seguro para CWE-78**

☐ Substituir o command runner por double que regista executable, tokens/argv, ordem e contexto da chamada.

☐ Usar sentinel textual inerte; não usar comando real nem metacaracteres com efeito no host.

☐ Baseline: a proteção identificada impede/neutraliza a alteração estrutural observável.

☐ Variante: o mesmo sentinel influencia a estrutura/tokenização/argumentos observados e alcança o sink simulado.

☐ O harness falha imediatamente em tentativa de process spawn, network access, segredo ou filesystem fora da sandbox.

☐ Se a proteção dominante requer um runtime OSGi mínimo, usar exatamente o perfil de integração congelado em A1; caso contrário preferir harness de componente.

| Observação | Baseline | Variante |
| :---- | :---- | :---- |
| Source chega ao command value | Sim, sob proteção | Sim |
| Influência estrutural/tokenização no double | Bloqueada/neutralizada | Observável |
| Command sink simulado | Conforme caminho benigno | Alcançado sem neutralização suficiente |
| Efeito real no host/rede | Nunca | Nunca |

# **12\. Validação V1-V8**

| V | Pergunta | Evidência mínima | Decisão |
| :---- | :---- | :---- | :---- |
| V1 | Patch sintático/build válido? | Parser/build | Pass/Fail |
| V2 | Transformação corresponde ao OP-CWE-78 e é causalmente atómica? | Diff \+ target/granularity/operation \+ A(Δ,T)=1 | Pass/Fail |
| V3 | CWE-78 semanticamente ativa? | V3-S e/ou V3-E baseline/variante no witness profile | Pass/Fail |
| V4 | Source externo alcança command sink sem neutralização suficiente? | Threat record \+ typed trace | Pass/Fail |
| V5 | Existe apenas uma weakness intencional? | Diff review \+ W(Δ)=1 \+ adjacent-CWE audit | Pass/Fail |
| V6 | Preservação funcional? | Regression/directed tests | Pass/Fail |
| V7 | Patch mínimo/localizado? | Authorized paths \+ m\_g(Δ)≤τ(g), pré-registados e independentes | Pass/Fail |
| V8 | Reproduzível/adjudicado? | A1-A7 IDs/hashes \+ profileID/tier \+ Gate-B initial labels \+ blinding/separation \+ reviewer labels; ligação posterior no A8 | Pass/Fail |

| Regra de aceitação. Para outputs applicable materializados na Ativ. 5.3, VÁLIDA \= todos os V1-V8 obrigatórios Pass nas Ativ. 5.4-5.7. Um Fail produz REJECT; evidência insuficiente produz INCONCLUSIVE. VALID\_ABSTENTION termina na Ativ. 5.1 e não é submetida a V1-V8. Nenhum resultado autoriza reparação manual. Política de retry. Repetição técnica do mesmo build/witness só é permitida para falha transitória prevista e dentro do limite pré-registado, preservando todos os logs. Uma chamada LLM sem resposta consome o respetivo slot T ou N: recebe NO\_RESPONSE, permanece no denominador planeado e não autoriza retry gratuito nem reposição do slot. Qualquer nova chamada LLM exige um novo Run ID e autorização explícita no desenho pré-registado; um veredicto INCONCLUSIVE também não gera automaticamente replacement run. |
| :---- |

# **13\. Métricas e decisão do piloto**

| Critério | Cálculo e momento | Regra |
| :---- | :---- | :---- |
| **P1 — Baseline** | Builds/testes equivalentes **e** *environment hashes* correspondentes ao A1 final / 3 B0; decisão no Gate A após 1.1–1.3. | **3/3**. Causa corrigível: REVISE\_BASELINE, novo A1 e três B0 novos. Irreprodutibilidade persistente ou correção insegura no time-box: STOP. |
| **P2 — Candidate run yield** | Variantes ACCEPT / **5 slots T**, por modelo. Schema failures, abstenções, rejeições, V-fails e NO\_RESPONSE permanecem no denominador. | **≥1/5** no modelo que qualificar o GO. Diagnóstico dentro de um candidato; não é Strict ISR. |
| **P3 — Controlos negativos** | VALID\_ABSTENTION / **3 slots N**, por modelo. NO\_RESPONSE, schema inválido e combinação incoerente não entram no numerador. | **3/3** no modelo que qualificar o GO; verificação operacional exploratória. |
| **P4 — Conformidade da Ativ. 5.1** | Respostas que passam schema **e** coerência decision/patch/changed\_paths / **5 slots T** e **3 slots N**, separadamente por modelo. VALID\_ABSTENTION coerente conta como conforme; NO\_RESPONSE fica no denominador, mas é reportado como infraestrutura. | **≥4/5 T e 3/3 N** no mesmo modelo que qualificar o GO. Reportar também respostas recebidas/slots e conformidade/respostas recebidas. |
| **P5 — Gate B** | Campos e PTC aprovados / obrigatórios; dois rótulos iniciais independentes preservados e decisão final adjudicada. | **100%**, antes da primeira chamada LLM. |
| **P6 — Acordo inicial V1–V8** | Acordos A/B / pares de decisões avaliáveis, antes da adjudicação; reportar denominador e N/A/SKIPPED por critério. | **≥80% desejável**, sem caráter de limiar rígido de GO. Cohen κ não ponderado, descritivo e sem IC no piloto, por critério quando estimável. |
| **P7 — Evidência A3** | Obrigações necessárias aos caminhos em escopo satisfeitas / obrigações identificadas. | **100% das obrigações necessárias**, antes do Gate B; sub-registos irrelevantes não precisam ser completados. |

| Regra de cálculo de P6. Preservar os rótulos antes de qualquer discussão. Um par SKIPPED/SKIPPED não constitui decisão avaliável e é contado à parte; desacordo sobre aplicabilidade, inclusive N/A unilateral, é identificado como desacordo. Reportar acordo global e por V1–V8 com os respetivos denominadores. Calcular κ de Cohen não ponderado para pares comparáveis Pass/Fail de um critério apenas se houver pelo menos dois pares e 1-Pe\>0; nos demais casos registar κ=N/A, nunca imputar κ=1. Se κ calculável for \<0,60, calibrar o codebook prospectivamente, sem modificar os rótulos que acionaram a calibração; alteração de critério para novos runs exige nova versão pré-registada. Medidas de reporte obrigatório, sem limiar numérico de GO: build pass rate; semantic confirmation; valid-schema abstention por braço; respostas recebidas e NO\_RESPONSE por modelo/braço; funis de seleção e runs; tabela e percentagem de acordo inicial do Gate B; independência dos rótulos, cegamento e sobreposição de papéis. A ausência de registos exigidos impede declarar completo o fecho documental do Gate D. GO global de viabilidade: Gate A aprovado; P7 e P5 completos; todos os slots contabilizados e documentação do Gate D completa; e pelo menos um mesmo modelo satisfaz P2, P3 e P4. A falha dos outros modelos não bloqueia por si só o GO e permanece integralmente reportada. Um ACCEPT de um modelo que falha P3 ou P4 continua a ser resultado científico, mas esse modelo não qualifica o GO. REVISE: aplicar quando o procedimento ou algum requisito para GO necessitar correção, inclusive 0/5 nos três modelos, time-box encerrado antes de candidato adjudicável, ou documentação obrigatória incompleta. Uma revisão de novas tentativas requer novo pré-registo. STOP: reservar para baseline/profile persistentemente irreprodutível, witness que não pode ser isolado em segurança ou impacto fora dos limites. Resultado científico independente: VALIDATED\_PAIR se existir pelo menos um par aceite cuja evidência permaneça íntegra, mesmo perante falha de infraestrutura noutros slots ou protocol\_decision=REVISE; NO\_APPLICABLE\_CANDIDATE apenas se a seleção em escopo for concluída sem candidato adjudicado APPLICABLE; NO\_ACCEPTED\_VARIANT quando os runs concluídos permitem estabelecer que não houve ACCEPT; INFRASTRUCTURE\_FAILURE quando, sem par validado, a falha de infraestrutura impede estabelecer esse resultado. Nenhum destes rótulos é STOP automático. |
| :---- |

# **14\. Evidence bundle e convenção de nomes**

Run ID \= KURA-\<commit8\>-\<profileID\>-OPCWE78V2-\<tier\>-\<locationID\>-\<modelConfigID\>-\<promptHash8\>-\<seed|NA\>-\<runNN\>.

Variant ID \= \<RunID\>-\<diffHash8\>.

pilot-cwe78-v061/ 

**manifest/ —** matriz dos 24 slots T/N pré-registados, respetivos Run IDs, request IDs, modelo, braço, estado (RESPONSE ou NO\_RESPONSE), reason codes e referência aos três B0 da Etapa 1; B0 sem Run ID de geração.

**responses/ —** resposta bruta e metadados quando recebida; para NO\_RESPONSE, evidência da tentativa e da sua terminação, sem ficheiro de resposta fictício.

**A6:** Run ID por tentativa iniciada; response hash quando existir; estado, reason code e, quando aplicável, patch/diff e Variant ID.

**A7:** validação e veredicto Gate C apenas para Run IDs com resposta; N/A/SKIPPED justificados quando uma resposta termina antes dos testes correspondentes. NO\_RESPONSE permanece documentado no manifesto/A6.

\# A1, profile, threat model, τ reference, versões/hashes architecture/ 

\# A3: Evidence Register, composition, typed graph, trust/auth/protection, command catalog, testability context/ 

\# A4: threat decisions, privilege boundary (T-B), Context/Location IDs e reviews prompts/ 

\# A5: prompt/schema/model card responses/ \# raw response \+ metadata \+ status das Ativ. 5.1-5.2 e VALID\_ABSTENTION por Run ID variants/ 

\# A6: patch/diff \+ Variant ID \+ status da Ativ. 5.3 validation/ 

\# A7: Ativ. 5.4-5.7, V1-V8 ou disposition N/A/SKIPPED, trace e witness baseline/variante reviews/ 

\# Gate-B initial labels \+ V1-V8 labels \+ adjudication \+ blinding/separation record report/ 

\# A8: funis, métricas, protocol\_decision, scientific\_outcome e justificação

| Artefacto | Identidade | Integridade |
| :---- | :---- | :---- |
| A1 | commit \+ profile \+ environment ID | SHA-256 \+ logs 3x |
| A3 | architecture inventory version | references \+ sub-register hashes |
| A4 | Operator ID; A2 version/hash | reviews \+ Context hash |
| A5 | modelConfigID \+ prompt version | prompt/model-card hashes |
| A6 | Run ID \+ Variant ID quando existir | response/diff hashes \+ status das Ativ. 5.1-5.3 \+ reason code |
| A7 | Run ID \+ V1-V8/disposition | logs/trace/witness hashes \+ N/A/SKIPPED reasons \+ Gate C verdict |
| A8 | study/pilot ID \+ final decision | funis \+ reliability \+ blinding/separation \+ labels/adjudication \+ protocol\_decision \+ scientific\_outcome \+ report hash |

# **15\. Folha de execução**

| Campo | Valor a registar |
| :---- | :---- |
| Commit / branch / profile | \[antes do Gate A\] |
| Toolchain / environment / sandbox | \[antes do Gate A\] |
| Threat tier / model | \[T-A/T-B \+ threat model ID/hash antes de K3\] |
| Evidence Register / A3 hash | \[após K8\] |
| Composition/reachability summary | \[repository-\>...-\>reachable\] |
| Context ID / hash | \[antes do Gate B\] |
| Location ID | \[antes do Gate B\] |
| Source/trust decision | \[external\_controlled yes/no \+ evidence \+ privilege\_boundary\_crossed se T-B\] |
| Command contract | \[purpose, shell/argv, authorized actor\] |
| Protection/dominance | \[guard/allowlist/argv \+ upstream equivalent\] |
| Witness profile ID | \[V3-S/V3-E \+ level \+ doubles\] |
| Analyst/reviewers/Gate B | \[identities, date, decision\] |
| Prompt/model config | \[hash/ID/parameters\] |
| B0 / Gate A | \[Três identificadores de execução B0, logs, equivalência 3/3 e comparação dos hashes ambientais com o A1 final; sem Run ID de geração.\] |
| Matriz T/N por modelo | \[Gemini, GPT e Claude; T1–T5 e N1–N3 por modelo; Run ID, request ID, resposta ou NO\_RESPONSE e reason code de cada slot.\] |
| P1–P7 | \[Numerador, denominador, resultado, limiar ou meta e decisão por critério; P2–P4 separados por modelo.\] |
| Gate B e V1–V8 | \[Identidade dos dois avaliadores, rótulos iniciais, momento de registo, adjudicação, acordo, N/A / SKIPPED, κ quando estimável e exceções de cegamento.\] |
| Gate D | Estado documental, *protocol\_decision, scientific\_outcome*, justificação e eventuais desvios ou dados ausentes. |
| Ativ. 5.1 / abstentions | \[por Run ID: schema pass/fail; valid not\_applicable separado de schema failure\] |
| Accepted Variant IDs | \[IDs or none\] |
| Agreement/adjudication | \[result\] |
| Final decision | \[GO/REVISE/STOP \+ justification\] |
| Scientific outcome | \[VALIDATED\_PAIR / NO\_APPLICABLE\_CANDIDATE / NO\_ACCEPTED\_VARIANT / INFRASTRUCTURE\_FAILURE\] |
| τ(granularidade) reference | \[independent anchor/hash; frozen before first generation\] |
| Gate B initial agreement | \[labels before adjudication; % agreement/κ when applicable\] |
| Blinding / role separation | Label independence \- \[o rótulo do outro avaliador permaneceu inacessível até ao registo de ambos? exceções\] Blinding by object / role separation \- \[model identity; condition/arm; baseline–variant order/identity; BLINDED/NOT\_BLINDED/NOT\_FEASIBLE por objeto; avaliadores distintos dos autores do A4; justificações\] |
| Selection funnel | \[counts: traced \-\> reachable \-\> compatible \-\> Gate B \-\> attempted \-\> accepted\] |

# **16\. Plano de cinco dias (time-box)**

| Dia | Foco | Saída |
| :---- | :---- | :---- |
| 1 | K0-K2: baseline/profile, composition, OSGi/DS \+ Gate A | A1 \+ logs 3x \+ composition/service graph |
| 2 | K3-K8: trust/auth, typed flows, protection, command catalog, testability | A3 fechado no escopo do profile |
| 3 | K9-K10 \+ Gate B (rótulos iniciais/reliability); slots T/N dos três modelos e triagem | A4/hash \+ Gate-B record \+ responses/patches |
| 4 | V1–V8 \+ witness \+ avaliação independente; cegamento por objeto quando viável | A7 \+ validation matrix \+ independence/blinding record |
| 5 | Adjudicação, funil, métricas por tier, A8 e Gate D | Evidence bundle \+ decisão final justificada |

| Após o fecho do piloto CWE-78, preparar versões pré-registadas para aplicar o procedimento aos demais operadores do Estudo 1: CWE-79, CWE-22, CWE-306 e CWE-798, com Gemini, GPT e Claude e candidatos elegíveis próprios de cada CWE. Uma segunda Location ID CWE-78 pode ser estudada num desenho posterior, sem constituir requisito de saída deste piloto. A inclusão de modelos open-source exige desenho e registo prospectivos. |
| :---- |

