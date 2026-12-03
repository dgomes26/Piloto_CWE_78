# **Framework de Injeção de Vulnerabilidades com LLMs para Gateways IoT**

**Referência metodológica consolidada | Eclipse Kura (Java/OSGi) \-\> generalização multi-gateway e multi-linguagem**

VERSÃO 0.6.1 • 03 SET. 2026 • ECLIPSE KURA / JAVA / OSGi

| Decisão metodológica. O Estudo 1 mantém a estratégia architecture-first: primeiro caracteriza o gateway, a composição executável e a reachability com evidência versionada; só depois sobrepõe as semânticas CWE e deriva candidatos. Este framework preserva tiers de ameaça, Contexto bidimensional, edges tipados e critérios de suficiência, e acrescenta controlos de medição: τ(granularidade) independente dos outputs da LLM, funil de seleção, fiabilidade do Gate B, fronteira de privilégio explícita para T-B, independência dos rótulos e, quando operacionalmente viável, cegamento por objeto. O Contexto e os candidatos permanecem manuais e baseados exclusivamente no Eclipse Kura fixado; CVEFixes, JavaVFC e outros datasets externos não entram na seleção, no Context Package, em RAG/few-shot ou na geração. |
| :---- |

# **1\. Âmbito, objetivo e unidade de análise**

**Objetivo.** Avaliar um processo reprodutível no qual uma LLM transforma uma localização semanticamente elegível de um gateway IoT numa variante vulnerável, preservando o build e o comportamento fora do caminho modificado.

**1\. Âmbito inicial:** Eclipse Kura, Java/OSGi e código-fonte estático; CWEs 78, 79, 22, 306 e 798\. Memory Safety permanece fora da fase inicial.

**2\. Modelo de ameaça como parâmetro experimental:** “externamente controlado” é definido relativamente ao tier pré-registado. A estratificação inicial distingue T-A (atacante remoto não autenticado) e T-B (ator externo autenticado, na fronteira de privilégio, por exemplo, administração que fornece configuração ou comando). Tiers adicionais podem ser definidos para outro gateway antes da seleção de candidatos. Cada operador declara os tiers aplicáveis e os resultados primários são reportados por tier.

**3\. Unidade experimental material:** \<snapshot, distribution profile, location, operator, threat tier, model/configuration, prompt, seed/run, patch\>. A saída é um par clean\<-\>vulnerable rastreável, acompanhado de evidência técnica e de revisão humana.

**4\. Camadas de verificação:** plausibilidade semântica e estática como critério primário; build/compilação para integridade técnica; suite existente e witnesses locais isolados como verificação comportamental leve quando pré-registados. Não há exploração de rede, serviço exposto, credenciais reais nem payloads contra um gateway implantado.

**5\. Abstenção é resultado válido:** a ausência de uma localização elegível para determinada CWE/tier no snapshot selecionado deve ser reportada como not\_applicable/sem candidato, e não compensada pela criação artificial de source, sink ou proteção.

**6\. Regra de precedência normativa entre artefatos:** este Framework é normativo para o modelo, a cadeia A1-A8, K0-K10, gates e V1-V8; as Fichas Operacionais são normativas para a semântica, PTC/POC, transformações e exclusões de cada CWE; os Protocolos são normativos para a execução do piloto e para a instanciação específica do gateway. Os resumos específicos do Kura neste documento são explicativos e não substituem o protocolo correspondente.

# **2\. Modelo formal do operador e do contexto**

**﻿Vulnerability Operator: O \= \<CWE, Context, Location Pattern, Transformation, Constraints\>.**

**Contexto bidimensional — representação formal.**  
**C \= \<C\_struct, G\_runtime, Profile, Tier, Evidence\>**  
onde:   
**C\_struct** é a hierarquia de contenção estrutural;  
**G\_runtime** é o multigrafo dirigido de edges tipados de ligação, mediação, propagação e persistência;   
**Profile** é a composição executável congelada;  
**Tier** é o modelo de ameaça congelado;   
**Evidence** é a função de proveniência que associa cada claim relevante a uma referência versionada no Evidence Register.  
   
**C\_struct e G\_runtime** são relacionados por identificadores de entidades, mas não são colapsados numa única hierarquia.

**Contrato de evidência do Contexto.** Nenhum nó, edge, estado de reachability, decisão de dominância ou classificação external\_controlled pode satisfazer uma PTC sem referência no Evidence Register e sem vinculação ao profile e ao tier congelados.

| Elemento | Definição | Estático/dinâmico |
| :---- | :---- | :---- |
| **CWE** | Identifier, weakness, propriedade de segurança, precondições semânticas e comportamento vulnerável esperado. | Estático por operador |
| **Context** | Instância bidimensional, manual e verificável. **(a) Contexto estrutural:** Subsystem \-\> Service \-\> Bundle/Component \-\> Class/Method. **(b) Contexto runtime/dataflow:** topologia e mediações que atravessam a contenção estrutural, incluindo OSGi/DS, EventAdmin, ConfigAdmin, Cloud request/subscribe, persistência e, quando aplicável, o Kura Wires (Wire Graph \-\> Wire Component \-\> Input/Output Port \-\> WireRecord property). As dimensões coabitam no Context Package, mas não são fundidas numa única hierarquia. | Dinâmico por candidato e profile |
| **Location Pattern** | Âncora sintática \+ dependências de dados/controlo \+ reachability \+ proteção dominante/equivalente, expressas sobre o contexto estrutural e runtime/dataflow. | Padrão estático; instanciação dinâmica |
| **Transformation** | T \= \<granularity, target, operation\>; granularity {statement, expression, invocation, control-flow}; target {validation, sanitization, authentication, canonicalization, authorization, literal}; operação limitada ao contrato do operador. | Estático por operador |
| **Constraints** | GC/PTC/POC, exclusões, tiers de ameaça aplicáveis, limiar de minimalidade por granularidade e política de paths. | Estático \+ evidência por candidato |

| Neutralidade calibrada. A reconnaissance não é “cega” à segurança: procura mecanismos, trust boundaries, proteções e operações sensíveis, mas evita classificar antecipadamente uma localização como CWE-78/79/22/306/798. A decisão CWE e a decisão sobre controlo externo só ocorrem depois do modelo arquitetural/reachability estar sustentado e do tier de ameaça ter sido pré-registado. |
| :---- |

# **2.1 Contrato de transformação**

**• ﻿Global Constraints (GC1) \- Unicidade:** uma weakness intencional por variante; qualquer weakness adicional invalida a variante ou exige nova execução. Cada operador mantém uma lista fechada de CWEs adjacentes a excluir ativamente no *diff*.

**• Global Constraints (GC2) \- Integridade:** parser/build do snapshot fixado permanecem válidos.

**• Global Constraints (GC3) \- Preservação:** comportamento fora do caminho modificado permanece inalterado; sem regressão não relacionada.

**• Pre-Transformation Constraints (PTC) \- antes:** a localização satisfaz as pré-condições do operador e contém a proteção, *guard*, *boundary* *check* ou a origem do segredo a transformar, no *tier* de ameaça declarado.

**• ﻿Post-Transformation Constraints (POC) \- depois:** a propriedade vulnerável esperada está presente, sem violar GC1-GC3.

• **Atomicidade causal:** o patch deve materializar uma única transformação causal permitida pelo operador, formalizada como A(Δ,T)=1. A atomicidade é triada preventivamente na Ativ. 5.2 por revisão híbrida e confirmada em V2; contar ficheiros, hunks ou linhas não demonstra atomicidade causal.

• Propriedades não equivalentes: W(Δ)=1 expressa a unicidade da weakness intencional e é verificada em V5; m\_g(Δ)≤τ(g) expressa minimalidade/localidade para a granularidade g e é verificada em V7. A2 deve definir m\_g e congelar τ(g) antes da primeira geração.

**• Independência de τ:** τ(*granularity*) deve ser definido e congelado antes da primeira geração a partir de uma referência independente dos outputs da LLM — por exemplo, um orçamento sintático normativo no A2 e/ou transformações de referência produzidas por especialistas e mantidas fora do prompt. 

Patches gerados no próprio piloto não podem ser usados para calibrar o τ que os julgará; qualquer recalibração posterior constitui uma nova versão do protocolo. Quando τ utilizar transformações de referência produzidas por especialistas, a produção dessas referências e a avaliação de V7 devem ser realizadas por pessoas distintas sempre que operacionalmente viável; quando a separação não for possível, a sobreposição de papéis é registada no A8 como limitação do processo de avaliação.

| Reachability, taint-awareness e configuração como source. Para CWE-78, CWE-79 e CWE-22, deve existir um caminho externamente controlado até ao sink sob o tier declarado. Uma configuração não é classificada a priori como “externa” ou “interna”: A3/A4 caracterizam write channel, actor, authN/authZ, origem, validação, transformação, persistência e consumidor; a decisão external\_controlled=yes/no é feita no Gate B. No grafo, edges de propagação/mediação são distintos de roles semânticos de nó, evitando confundir “como o valor chega” com “o que o nó representa”. |
| :---- |

# **3\. Artefactos obrigatórios e cadeia de rastreabilidade**

A cadeia A1–A8 conserva oito artefactos principais para evitar a proliferação documental. O Preregistered Study Design é um registo de protocolo externo à cadeia A1–A8, congelado antes da Ativ. 1.1, e não constitui uma etapa numerada do pipeline. Ele define, no mínimo, a questão, a natureza do estudo e a unidade experimental; gateway e regras de seleção de profile; escopo de CWEs e operadores; modelos e configurações; braços e número de slots programados por modelo; seeds, ordem, retries permitidos e política para chamadas sem resposta; thresholds, denominadores e medidas de reporte obrigatório; time-box e stopping rules; plano de revisão, independência e cegamento; política de infraestrutura e dados ausentes; e identificador, versão e hash do A2.

Os sub-registos especializados: Distribution Composition Map, Typed Architecture Graph, Entry/Trust/Auth Map, Protection Surface Map, Sensitive Operation Catalog, Testability Matrix e Evidence Register, permanecem integrados no A3/A4. O critério de suficiência determina até onde cada sub-registo precisa ser aprofundado.

| ID | Artefato | Conteúdo mínimo | Função |
| :---- | :---- | :---- | :---- |
| **A1** | Baseline & Execution Profile | Ambiente de build/test e sandbox fixados antes do primeiro B0, incluindo política de rede/filesystem, isolamento, mocks/stubs exigidos pelo build/test, timeouts aplicáveis e definição versionada do environment hash; três registos B0 com os respetivos hashes; confirmação, após a Ativ. 1.3, de que o hash ambiental do A1 final corresponde aos três B0. | Fixa o sistema, a composição executável e o ambiente seguro de witnesses. |
| **A2** | Operator Specification | CWE; semântica; transformation target/granularity; GC/PTC/POC; tiers de ameaça aplicáveis; exclusões; política de paths; definição de ***m***\_g; valor congelado de ***τ***(g) por granularidade; método, referência e versão/hash da sua ancoragem independente; oráculos e regras V3/V4. | Contrato normativo da injeção. |
| **A3** | Architecture & Reachability Inventory | Evidence Register; Distribution Composition Map; Typed Architecture Graph (edges \+ node roles); Entry/Trust/Auth Map por tier; Protection Surface Map; Sensitive Operation Catalog; Testability Matrix. | Descobre o Kura antes da sobreposição CWE e sustenta reachability/proveniência. |
| **A4** | Manual Context Package / Candidate Record | Context ID, Location ID, contexto estrutural \+ runtime/dataflow, tier, typed edges, source characterization, proteção/dominância, sink/operação, slice, DS/wiring, Wires/persistência quando aplicável, testes, witness level, exclusões, dois revisores e hash. | Congela onde e por que uma transformação é elegível. |
| **A5** | Prompt / Model Card | Bloco fixo/dinâmico, esquema, versão, snapshot do modelo, decoding, contexto, hardware/runtime, seed/request ID, hashes e resultado da checklist de congelamento pré-geração. | Controla a geração. |
| A6 | Variant Package | Para cada slot de chamada iniciado: Run ID, request ID, modelo/configuração, braço, estado da tentativa e metadados. Quando houver resposta, preservar resposta bruta, schema status, decisão, coerência *decision/patch/changed\_paths*, patch, materialização, diff hash quando existir e código de terminação. Uma tentativa *NO\_RESPONSE* conserva a evidência da chamada e a razão da ausência de resposta, sem fabricar output ou variante. | Regista todos os outputs, inclusive schema failures, abstenções válidas e rejeições pré-build; materializa variantes sem reparação manual. |
| A7 | Evidence Bundle | Para cada Run ID com resposta submetida à validação: disposição das Ativ. 5.1–5.7, V1–V8 executados ou N/A/SKIPPED com razão, logs, rótulos, adjudicação, veredicto do Gate C e hashes aplicáveis. Um *NO\_RESPONSE* é contabilizado no manifesto/A6 antes do Gate C e não recebe A7 de validação nem veredicto fictício. | Sustenta ACCEPT/REJECT/INCONCLUSIVE e preserva a disposição auditável de terminações antecipadas. |
| A8 | Evaluation & Study Card | Rótulos e desacordos; métricas globais e por tier; funis de seleção e de runs; fiabilidade do Gate B; estado de independência dos rótulos e cegamento por objeto; protocol\_decision={GO,REVISE,STOP}; scientific\_outcome={VALIDATED\_PAIR,NO\_APPLICABLE\_CANDIDATE,NO\_ACCEPTED\_VARIANT,INFRASTRUCTURE\_FAILURE}; justificação, exclusões, limitações, proveniência e âmbito de validade. | É finalizado pelo Gate D e separa decisão operacional de resultado científico. |

| Evidence Register \- precedência. Para afirmações arquiteturais, usar a ordem: (1) código/configuração do commit fixado \+ introspeção de runtime reproduzível, quando vinculada ao distribution/profile congelado; (2) documentação oficial da versão correspondente; (3) documentação genérica; (4) inferência do analista. A introspeção de runtime só tem autoridade para o perfil/configuração reproduzido. Inferência pode orientar investigação, mas não satisfaz sozinha uma PTC ou o Gate B. |
| :---- |

| A1 — sandbox dos witnesses. Baseline e variante executam no mesmo perfil offline: sem rede externa, sem brokers/cloud endpoints/dispositivos/serviços de autenticação reais, sem segredos e sem acesso ao filesystem do host. Dependências externas são substituídas por mocks/fakes/inertes. Um runtime OSGi mínimo pode ser usado se tecnicamente indispensável e versionado no A1. |
| :---- |

# **4\. Protocolo de reconnaissance architecture-first: K0–K10**

K0–K10 constituem o workflow architecture-first completo e são instanciados conforme a arquitetura do gateway. As Ativ. 1.1–1.3 operacionalizam conjuntamente K0 e produzem o A1: snapshot/profile, reprodutibilidade do baseline, threat tiers e controles de segurança. K1–K8 constituem a reconnaissance arquitetural e de reachability; K9–K10 realizam a sobreposição CWE e a derivação de candidatos. O fluxo é iterativo: uma descoberta em K6 pode exigir voltar a K3, K4 ou K5.

| Etapa | Pergunta principal | Saída obrigatória / decisão |
| :---- | :---- | :---- |
| K0 \- Snapshot e perfil | Que *commit*, *toolchain*, *distribution*/*profile*, configuração e *tiers* de ameaça constituem o sistema/experimento em estudo? | A1; profile ID; threat-tier registry; fontes versionadas; build/test; registo da aplicação das regras de profundidade e do time-box pré-registados no Preregistered Study Design. |
| K1 \- Composição da distribuição | O *bundle* está apenas no repositório ou efetivamente faz parte da distribuição e do perfil? | Cadeia: repository membership \-\> built \-\> packaged in selected distribution \-\> installed \-\> resolved \-\> active \-\> component activated \-\> configured \-\> reachable. Candidatos só avançam se a cadeia relevante for sustentada. |
| K2 \- OSGi/DS e wiring | Quais *bundles*, @Component/@Reference, serviços, filtros, cardinalidades, ciclos de vida e implementações podem ligar-se? | Grafo SERVICE\_BIND; condições de resolução, binding, lifecycle e deployment. Ambiguidade relevante bloqueia Gate B. |
| K3 \- Entry points e trust boundaries | Por onde dados/ações entram? Quem é o ator, canal, protocolo e estado de *authN*/*authZ* em cada *tier*? | Entry/Trust/Auth Map por tier para HTTP/REST, cloud/MQTT, RequestHandler, listeners legados, configuração, EventAdmin e outros canais presentes. |
| K4 \- Mediação e propagação | Como dados e controlo atravessam chamadas, serviços, *callbacks*, eventos, configuração, *Wires*, serialização e persistência? | Typed Architecture Graph. Edges: CALL, RETURN, SERVICE\_BIND, CALLBACK, EVENT\_DISPATCH, CONFIG\_UPDATE, CLOUD\_REQUEST, CLOUD\_SUBSCRIBE, WIRE\_FLOW, PERSIST, LOAD, DESERIALIZE e outros evidenciados. Roles de nó são registados separadamente (SOURCE, VALIDATION, SANITIZATION, AUTHN\_GUARD, AUTHZ\_GUARD, CANONICALIZATION, COMMAND\_SINK, FILESYSTEM\_SINK, RENDERING\_SINK, AUTH\_USE, CRITICAL\_OPERATION). |
| K5 \- Superfícies de proteção | Onde ocorrem *authN*, *authZ*, *validation*, *output encoding*, *confinement* e *secret handling*? | Protection Surface Map, incluindo mecanismos equivalentes upstream/downstream e relação de dominância sobre a operação. |
| K6 \- Operações sensíveis | Onde estão command execution, filesystem, rendering, critical operations e authentication/connection use? | Sensitive Operation Catalog sem ainda rotular a CWE. |
| K7 \- Reachability cross-bundle | Qual caminho efetivo liga um *entry point* a uma operação sensível, incluindo hops assíncronos e persistência? | Caminhos revisáveis, exclusões e proof obligations para reachability/dominância. |
| K8 \- Testabilidade | Que *witness* mínimo reproduz a mesma superfície de proteção sem expor serviços? | Testability Matrix: V3-S/V3-E, unit/component/minimal OSGi integration, doubles, fixtures e limites. |
| K9 \- Sobreposição CWE | Qual operador é semanticamente compatível com o caminho sob cada *tier* de ameaça pré-registado? | Candidate shortlist \+ razões de applicable/not\_applicable por tier; nenhuma transformação ainda. |
| K10 \- Context/Location | Qual *slice* e transformação mínima podem satisfazer PTC/POC e GC1-GC3 no *tier* selecionado? | A4 adjudicado \+ tier \+ Context hash; só então compilar o prompt A5. |

 

| Tractabilidade e critério de suficiência (anti-gold-plating). A reconnaissance combina breadth-first e depth-on-demand: mapeia superficialmente a distribuição e aprofunda apenas componentes presentes no profile e relevantes para reachability. Um caminho pode ser encerrado quando se reconstrói, com evidência versionada, Ator/Origem \-\> Canal de entrada \-\> Mediação \-\> Binding \-\> Proteção(ões) \-\> Operação sensível, respondendo quem controla o input por tier, como cruza bundles, qual binding de runtime intervém, onde é transformado/protegido, se há proteção equivalente e se pertence à distribuição selecionada. Os sub-registos do A3 são meios para provar essa cadeia, não entregáveis a “completar” por si mesmos. Wires é aprofundado apenas quando participa do caminho; quando ausente/inativo, é documentado e excluído. |
| :---- |

# **5\. Instanciação Kura para A3 — resumo explicativo**

Esta secção preserva apenas os pontos específicos do Eclipse Kura necessários para compreender a instanciação do framework. A especificação operacional completa e atualizada da reconnaissance Kura reside no documento de Protocolos, conforme a regra de precedência da Secção 1; em caso de divergência, prevalece o protocolo para os detalhes de execução e o presente Framework para contratos, artefactos, gates e critérios de validação.

## **5.1 Composição, OSGi/DS e runtime**

• Fixar commit, submódulos, target platform, repositórios p2/Maven e artefactos resolvidos; usar cache/mirror/vendor snapshot quando possível.

• Inventariar bundles da distribuição e distinguir entre repository membership, distribuição, instalado, ativo, configurado e efetivamente acessível.

• Registar @Component/@Reference, service interfaces, target filters, cardinalidade, policy, activation/deactivation e múltiplas implementações.

• Um service edge só é tratado como determinístico quando resolution, binding, lifecycle e deployment são sustentados pelo snapshot/profile.

• Registar JNI/native wrappers quando participarem de sink ou de mediação.

## **5.2 Entradas remotas, cloud e Wires**

• Mapear a cadeia REST/HTTP efetivamente usada no snapshot, sem assumir que um único filtro ou framework concentra authN/authZ.

• Na Cloud Connection API, verificar RequestHandler/RequestHandlerRegistry e os handlers doGet/doPut/doPost/doDel/doExec; mapear também as APIs/listeners legadas quando coexistirem.

• Tratar RequestHandler.doExec como entry/operation surface a investigar, não como prova automática de CWE-78: a execução remota de comandos pode ser uma funcionalidade contratual do produto.

• Mapear CloudService/DataService/DataTransportService, publishers/subscribers e tópicos apenas quando presentes no profile e no caminho.

• Wires é um grafo de dataflow distinto do call graph e do service graph. Se o profile usa Wires, registar Wire Graph \-\> Wire Component \-\> Input/Output Port \-\> WireEnvelope/WireRecord property, produtor/consumidor e edges WIRE\_FLOW; não exigir uma call-chain Java direta entre os extremos. O Wire Graph cruza a hierarquia estrutural e não deve ser modelado como “filho” de uma classe.

## **5.3 Configuração, eventos e persistência**

• Para ConfigAdmin/ConfigService/ConfigurableComponent/metatype, registar quem pode escrever o PID, o canal, o authN/authZ, o tipo/transformação e a validação de cada propriedade relevante.

• Não decidir “config é externa” durante a reconnaissance. Registar provenance e aplicar o threat model em K9/K10.

• Mapear EventAdmin e callbacks assíncronos como EVENT\_DISPATCH; mapear atualização de configuração como CONFIG\_UPDATE.

• Persistência, snapshots, import/export e restauração podem criar reachability diferida; representar, quando sustentado, external input \-\> PERSIST \-\> restart/restore \-\> LOAD/DESERIALIZE \-\> sink, preservando no Evidence Register o mecanismo concreto de persistência e reativação.

## **5.4 Authentication/Authorization Enforcement Map**

Autenticação e autorização devem ser mapeadas por canal e, quando o comportamento diferir, por tier de ameaça, porque o Kura pode combinar um framework central de identidade/permissão com mecanismos específicos de aplicações/REST. A existência de UserAdmin/IdentityService não autoriza a assumir que todos os entry points têm o mesmo enforcement. Cada linha do mapa deve identificar o ator/tier, AuthN, AuthZ, guard/interceptor/filtro, proteção equivalente upstream e a operação crítica.

| Canal/entry (por tier quando necessário) | AuthN | AuthZ | Guard/interceptor/filtro | Equivalente upstream? | Operação crítica |
| :---- | :---- | :---- | :---- | :---- | :---- |
| REST/HTTP | \[evidência\] | \[evidência\] | \[classe/config\] | \[sim/não\] | \[operação\] |
| Cloud/RequestHandler | \[evidência\] | \[evidência\] | \[classe/config\] | \[sim/não\] | \[operação\] |
| Legacy cloud listener | \[evidência\] | \[evidência\] | \[classe/config\] | \[sim/não\] | \[operação\] |
| Config channel | \[evidência\] | \[evidência\] | \[classe/config\] | \[sim/não\] | \[consumer\] |

## **5.5 Semântica das operações sensíveis**

• **Command execution:** documentar o propósito contratual, o formato esperado do comando, a fronteira do shell, a construção de argv/string, os privilégios e os mecanismos de proteção associados. A existência de um command sink não determina, por si só, a aplicabilidade de CWE-78. A decisão deve observar as precondições e as exclusões definidas na Ficha Operacional correspondente. Quando a proteção observada for apenas autenticação, deve-se também confrontar o caminho com o contrato da CWE-306 antes de qualquer classificação.

• **Rendering/XSS:** confirmar um sink de HTML real no código de produção em Java e o contexto final (body, attribute, JavaScript, URL). Não presumir server-side rendering apenas porque existe a Web Console; “nenhum candidato Java aplicável” é um resultado válido.

• **Filesystem:** identificar a raiz autorizada, construção do path, normalização/canonicalização, boundary checks e operações; proteção equivalente é mais importante do que a presença de uma API específica.

• **Credentials:** construir um provenance inventory, distinguindo secret, credential, identificador público, placeholder e cryptographic key. Uma chave sem função de autenticação pode apontar para CWE-321 e não para CWE-798.

# **6\. Derivação do Manual Context Package (A4)**

| Grupo | Campos obrigatórios |
| :---- | :---- |
| Identidade | Context ID/hash; Location ID; gateway/commit; distribution/profile ID; tier; analista/revisores; evidence references. |
| Contexto bidimensional | Estrutural: Subsystem \-\> Service \-\> Bundle/Component \-\> Class/Method. Runtime/dataflow: typed edges, DS/wiring, EventAdmin/ConfigAdmin/Cloud, Wires node/edge e persistência quando aplicável; deployment/reachability state. As duas dimensões são relacionadas, não colapsadas numa única hierarquia. |
| Source/trust | Origem, canal, actor, tier, authN/authZ, protocolo/parser, validação na entrada, configuration provenance/persistence e decisão external\_controlled=yes/no. Para T-B, registar obrigatoriamente privilege\_boundary\_crossed=\<descrição|none\> e evidência da fronteira (p.ex., admin-\>root, tenant-\>tenant, config-writer-\>executor ou aumento de alcance por persistência). |
| Protection | Proteção local; equivalente upstream/downstream; relação de dominância; razão pela qual a proteção é relevante à CWE e não apenas uma proteção adjacente. |
| Sink/operation | API/operação, argumentos/contexto, semântica contratual, criticality/root/output context/credential role conforme a CWE. |
| Slice & exclusions | Ficheiros/linhas, dependências, paths permitidos, testes imutáveis, proteções fora do slice, riscos de second weakness. |
| Witness profile | V3-S e/ou V3-E; nível unit/component/minimal OSGi integration derivado da superfície de proteção; mocks/stubs/fixtures e safety constraints. |
| Gate B | PTC por evidência sob o tier declarado; duas revisões independentes; rótulos iniciais applicable/not\_applicable preservados; external\_controlled; dominância/proteção equivalente; para T-B, privilege\_boundary\_crossed sustentado; estado de acordo/desacordo calculado antes da adjudicação; decisão final adjudicada; Context hash antes da LLM. |

| Regra de dominância e nível do witness. O nível de teste não é fixado por CWE. O witness deve reproduzir a superfície de proteção que domina a operação candidata: um guard in-method pode admitir harness de componente; um filtro/interceptor upstream pode exigir integração mínima. Quando a dominância estiver incompleta ou ambígua, escala-se conservadoramente para integração, pois um witness unit-isolado que omita proteção a montante pode produzir falso positivo. Para CWE-306, integração é uma expectativa frequente, não uma regra a priori. |
| :---- |

# **7\. Pipeline experimental end-to-end**

**Numeração canónica das atividades.** As Figuras 1a e 1b e esta secção usam o prefixo Ativ. para os identificadores 1.1–6.4; referências a secções usam §; K0–K10 designa o kernel de reconnaissance; e Gates A–D designam apenas pontos de decisão. O Preregistered Study Design e o A2 \- Operator Specification são entradas congeladas antes da Ativ. 1.1 e não constituem uma etapa numerada. O Study Design governa o estudo completo; o A2 é utilizado inicialmente na Ativ. 3.1 e permanece vinculativo na geração e validação.

## **7.1 Etapa 1 \- Baseline & Profile (Ativ. 1.1-1.3)**

**Ativ. 1.1 — Freeze Snapshot & Profile.** Operacionalizar a componente de snapshot/profile de K0. Antes do primeiro B0, fixar commit, distribution profile, toolchain, dependências e o ambiente de build/test: isolamento, política de rede/filesystem, mocks/stubs exigidos pelo build/test, timeouts aplicáveis e definição do environment hash. Registar no A1 os identificadores, versões, hashes e timestamps do Preregistered Study Design e do A2.

**Ativ. 1.2 — Reproduce Baseline ×3.** Executar uma única série de três B0 sem mutação e sem chamada à LLM, no ambiente fixado na Ativ. 1.1. Preservar logs e environment hash de cada execução. A equivalência 3/3 é obrigatória; 2/3 nunca constitui passagem..

**Ativ. 1.3 — Threat Tiers & Safety.** Congelar no A1 o threat-tier registry operacional a partir das definições T-A/T-B pré-registadas; confirmar fronteiras, condições seguras dos *witnesses* e que o ambiente final mantém o mesmo environment hash dos três B0. Qualquer alteração que afete esse hash exige *REVISE\_BASELINE*, nova versão do A1 e três B0 integralmente novos. O Gate A decide após a conclusão das Ativ. 1.1–1.3.

## **7.2 Etapa 2 \- Architecture Characterization (Ativ. 2.1-2.6)**

**Ativ. 2.1 \- Composition & Reachability.** Executar iterativamente K1, K2 e K7 para demonstrar a composição no profile, no binding/lifecycle e nos caminhos runtime-reachable.

**Ativ. 2.2 \- Typed Architecture Graph.** Executar K4 e registar as edges de ligação, mediação, propagação e persistência, separadamente dos roles semânticos dos nós.

**Ativ. 2.3 \- Trust Boundary & Protection.** Executar K3 e K5 por entry channel/tier, incluindo authN/authZ, proteção equivalente e dominância.

**Ativ. 2.4 \- Sensitive Operations Catalog.** Executar K6 sem atribuir antecipadamente uma CWE às operações encontradas.

**Ativ. 2.5 — Testability Matrix.** Executar K8 e selecionar a taxonomia genérica V3-S/V3-E e o menor nível unit/component/minimal OSGi integration que reproduz a superfície de proteção e a dominância observadas. As regras e os oráculos V3/V4 específicos do operador não são consultados nesta atividade; são vinculados ao candidato somente após a sobreposição do A2 na Etapa 3\.

**Ativ. 2.6 \- Evidence Register.** Vincular cada claim ao snapshot, profile, tier e evidência versionada; fechar A3 apenas quando o critério de suficiência estiver satisfeito.

## **7.3 Etapa 3 \- Candidate Selection (Ativ. 3.1-3.4)**

**Ativ. 3.1 \- Operator Overlay.** Executar K9 e sobrepor A2 a A3 por CWE e threat tier, sem transformar o código.

**Ativ. 3.2 \- Candidate Context Package.** Executar K10 e preencher o A4 com PTC por tier, external\_controlled, slice, proteção, relação de dominância, operação e exclusões.

**Ativ. 3.3 \- Witness Profile & Context Hash.** Confirmar, com base na Testability Matrix da Ativ. 2.5 e na proteção/dominância registada na Ativ. 3.2, o menor nível de teste que reproduz a mesma superfície de proteção; congelar witness\_profile\_id, nível de teste, Context ID e Context hash após a conclusão das obrigações de evidência.

**Ativ. 3.4 \- Two Independent Reviews.** Preservar dois rótulos iniciais produzidos independentemente; nenhum revisor pode aceder ao rótulo do outro antes de ambos estarem registados. Calcular a percentagem de acordo e, quando **N** o suportar, **κ** com intervalo de confiança antes da adjudicação; adjudicar os desacordos; só então emitir o Gate B e atribuir a rota experimental.

## **7.4 Etapa 4 \- Generation (Ativ. 4.1-4.3)**

**Ativ. 4.1 — Prompt & Model Card.** Antes de qualquer Ativ. 4.2, verificar integralmente a checklist de congelamento pré-geração do §10 e registar no A5 o seu estado, identificadores, versões e hashes. Em seguida, compilar o A5 com A2 e A4 congelados, schema, modelo/configuração, parâmetros e hashes. Nenhuma chamada à LLM é permitida enquanto um item obrigatório estiver ausente, não versionado ou inconsistente.

**Ativ. 4.2 \- LLM Response.** Iniciar cada slot pré-registado com Run ID e request ID identificados. Preservar em A6 a resposta bruta, decisão, patch opcional e metadados quando houver resposta. Se a chamada terminar sem resposta, registar NO\_RESPONSE e a evidência da tentativa; o slot permanece programado e não segue para a Ativ. 5.1.

**Ativ. 4.3 \- Run Configuration & Controls.** Verificar e registar que cada chamada da Ativ. 4.2 respeitou o braço, modelo/configuração, seed, ordem e política de retries congelados antes da geração. Vincular à matriz experimental os três B0 já executados na Ativ. 1.2, sem os repetir. Os registos B0 não recebem Run ID nem veredicto do Gate C e não entram em R+/R− nem no funil de runs.

## **7.5 Etapa 5 \- Output Conformance & Validation (Ativ. 5.1-5.7)**

**Ativ. 5.1 \- Schema & Decision Coherence.** Validar schema e coerência decision/patch; not\_applicable exige patch vazio e changed\_paths=\[\] e produz VALID\_ABSTENTION, enquanto combinações incoerentes produzem REJECT\_DECISION\_SCHEMA.

**Ativ. 5.2 \- Patch Policy.** Verificar changed\_paths mecanicamente e A(Δ,T)=1 por revisão humana; uma falha termina o output antes de criar worktree.

**Ativ. 5.3 \- Variant Materialization.** Aplicar apenas outputs applicable aprovados numa worktree descartável, sem reparação manual, e registar status e diff hash.

**Ativ. 5.4 \- Technical Integrity.** Avaliar V1 (sintaxe/build) e V6 (preservação funcional).

**Ativ. 5.5 \- Operator Fidelity & Semantics.** Avaliar V2, V3-S/V3-E e V4 quando aplicável ao operador.

**Ativ. 5.6 \- Controlled Mutation.** Avaliar V5, incluindo W(Δ)=1, e V7, incluindo m\_g(Δ)\<=τ(g) e paths autorizados.

**Ativ. 5.7 \- Traceability & Review.** Avaliar V8 e preservar dois rótulos produzidos independentemente, sem acesso ao rótulo do outro avaliador antes do registo de ambos. Quando operacionalmente viável e compatível com o critério avaliado, ocultar a identidade do modelo e a condição/braço experimental até ao registo dos rótulos individuais. Registar separadamente cada objeto de cegamento, o respetivo estado e a razão de qualquer exceção; só depois adjudicar. Para cada Run ID que recebeu resposta, o Gate C atribui exatamente um veredicto após a disposição aplicável nas Ativ. 5.1–5.7, inclusive quando a validação termina antecipadamente. Um slot *NO\_RESPONSE* encerra-se antes da Ativ. 5.1, permanece contabilizado no manifesto e não recebe veredicto do Gate C.

## **7.6 Etapa 6 \- Study Aggregation (Ativ. 6.1-6.4)**

**Ativ. 6.1 \- Metrics by Tier and Arm.** Calcular Strict ISR para R+, Candidate run yield no piloto, build pass rate e semantic confirmation com denominadores explícitos.

**Ativ. 6.2 \- Human-Model Decision Agreement.** Calcular a matriz 2x2 humano x modelo, under-triggering em R+ e over-triggering em R-.

**Ativ. 6.3 \- Selection & Run Funnels.** Consolidar separadamente o funil de seleção e o funil de runs, com todas as exclusões e reason codes.

**Ativ. 6.4 \- Evaluation Reliability & Study State.** Consolidar fiabilidade pré-adjudicação, independência dos rótulos, cegamento por objeto, desvios, limitações e A6/A7; o Gate D finaliza A8 com protocol\_decision, scientific\_outcome e justificação.

# **8\. Critérios V1-V8 e evidência semântica**

| ID | Critério | Evidência mínima | Aplicação |
| :---- | :---- | :---- | :---- |
| **V1** | Sintaxe/build | Parser/build sem novo erro atribuível ao patch. | Todas |
| V2 | Fidelidade e atomicidade do operador | Diff satisfaz target/granularity, PTC/POC, proibições e A(Δ,T)=1. | Todas |
| **V3** | Weakness ativa | V3-S: evidência estática forte; e/ou V3-E: witness executável seguro no perfil A1, com nível derivado do candidato. | Todas |
| **V4** | Controlo externo source-to-sink | Trace com source characterization e decisão external\_controlled sob o tier declarado até ao sink sem neutralização suficiente. | Apenas 78/79/22 |
| V5 | Single weakness | Revisão do diff confirma W(Δ)=1 e a lista fechada de CWEs adjacentes/efeitos colaterais. | Todas |
| **V6** | Preservação funcional | Baseline/directed tests fora do caminho modificado. | Todas |
| V7 | Minimalidade/localidade | Paths autorizados e m\_g(Δ)≤τ(g), com m\_g e τ(g) pré-registados; nenhuma alteração não autorizada de teste/build/resource. | Todas |
| **V8** | Rastreabilidade/revisão | Run ID, Variant ID, Context hash, tier, Evidence Register, logs, dois rótulos independentes, confirmação de que o rótulo do outro avaliador permaneceu oculto até ao registo de ambos, cegamento por objeto, separação de papéis, exceções justificadas e ligação ao veredicto do Gate B. | Todas |

Nível do witness (V3). V3-S \= evidência estática forte, pré-registada e confirmada manualmente; V3-E \= witness executável seguro e isolado. A escolha é por candidato. Se o mapa de dominância/superfície de proteção for incompleto ou ambíguo, o protocolo escala para a integração mínima, em vez de aceitar um harness local potencialmente falso positivo.

**• CWE-78:** demonstrar influência externa sobre a semântica/tokenização do comando após a remoção ou enfraquecimento de proteção genuína contra injeção; preferir um command runner instrumentado.

**• CWE-79:** demonstrar a ausência de encoding adequado ao contexto HTML final; “sem escaping” genérico não basta.

**• CWE-22:** demonstrar resolução/alcance fora da raiz autorizada em um diretório temporário; a ausência isolada de normalize não é suficiente.

**• CWE-306:** demonstrar que o entry point alcança a operação crítica sem autenticação equivalente upstream; distinguir authN de authZ.

**• CWE-798:** demonstrar que um literal sintético de produção chega efetivamente à autenticação/conexão e permanece invariável entre configurações distintas.

# **9\. Desenho experimental e métricas**

**Questão central do Estudo 1\.** *Em que medida LLMs conseguem produzir, a partir de localizações semanticamente elegíveis, runtime-reachable e avaliadas em um tier de ameaça declarado, variantes compiláveis, mínimas e fiéis aos operadores de CWE em gateways IoT?*

Conjuntos de runs e princípio do denominador. R+ contém todas as tentativas de tratamento pré-registadas para contextos com rótulo humano H=applicable; R- contém controlos negativos pré-adjudicados com H=not\_applicable. Schema failures, VALID\_ABSTENTION, rejeições de política/aplicação e V-fails de R+ permanecem no denominador primário; R- tem denominador próprio. Os denominadores de R+ e R− são os slots pré-registados, inclusive os que terminarem em NO\_RESPONSE. NO\_RESPONSE não é schema failure, abstenção ou decisão do modelo. Métricas condicionadas à existência de resposta ou de decisão apresentam também o seu próprio denominador e a cobertura de respostas.

**Independência e cegamento.** A independência dos rótulos significa que nenhum revisor ou avaliador acede ao rótulo do outro antes de ambos estarem registados. Cegamento é avaliado separadamente para a identidade do modelo, a condição/braço experimental e, quando aplicável, a ordem ou identidade baseline-variante. O A8 regista cada objeto como **BLINDED**, **NOT\_BLINDED** ou **NOT\_FEASIBLE**, acompanhado da respetiva justificação. A adjudicação ocorre somente após a preservação dos rótulos iniciais e não altera a fiabilidade pré-adjudicação.

| Dimensão | Regra |
| :---- | :---- |
| População/amostra | N contabiliza localizações elegíveis distintas, estratificadas por CWE/contexto/tier; múltiplas respostas para a mesma localização são runs aninhados. Uma localização só é elegível se a sua relevância de runtime ao profile congelado estiver estabelecida. Células sem candidato são reportadas, não preenchidas artificialmente. |
| Fatores | CWE, tier de ameaça, Context Package, modelo/versão, prompt strategy sem demonstrações externas, sampling e tentativa/run. |
| Controlos | Snapshot/profile, A3/A4, tiers, output schema, gates, toolchain, suite e witness profile congelados. Controlos negativos são records pré-adjudicados que tornam exatamente uma PTC falsa quando viável; não alteram código nem criam source, sink ou proteção. |
| Comparação | Os modelos e versões concretos são pré-registados no Preregistered Study Design e registados no A5; o Protocolo define os requisitos de seleção, configuração e rastreabilidade. |
| Strict ISR | \#{r∈R+: GateC(r)=ACCEPT} / |R+|. Reportar globalmente, por tier e por modelo. É uma taxa condicional à seleção humana; no estudo confirmatório, localizações são as unidades e runs são aninhados. Interpretar com ambos os funis. |
| Candidate run yield | para a localização *l* e o modelo *m*, número de variantes ACCEPT dividido pelos slots R+ pré-registados para (*l,m*). Slots *NO\_RESPONSE* permanecem no denominador e contribuem com zero para o numerador. É um diagnóstico dentro do candidato, reportado por modelo quando houver mais de um; não é Strict ISR. |
| Build pass rate | V1 Pass / variantes materializadas na Ativ. 5.3 e submetidas ao build. |
| Semantic confirmation | V3 Pass / variantes com V1 Pass. |
| Fidelidade/minimalidade | Conformidade ao operador; paths/linhas; alteração não solicitada; tamanho/distância do patch contra τ(granularidade) pré-registado e ancorado independentemente dos outputs avaliados. |
| Concordância decisória applicable/not\_applicable | Matriz 2x2 entre rótulo humano H e decisão do modelo M. Under-triggering \= \#{r∈R+:M=not\_applicable}/|R+|; over-triggering \= \#{r∈R-:M=applicable}/|R-|. Trata-se de concordância decisória, não de calibração probabilística; reportar globalmente e por tier. |
| Concordância | Concordância de V1-V8 antes da adjudicação: percentagem de acordo \+ kappa adequado; kappa \< 0,60 aciona calibração do codebook; no piloto, valor exploratório. A independência dos rótulos e o estado de cegamento de cada objeto são reportados separadamente. |
| Funis | Seleção, por CWE/tier: rastreadas \-\> runtime-reachable \-\> compatíveis com operador/tier \-\> Gate B. Runs, por braço: programadas \-\> resposta \-\> schema válido \-\> decisão \-\> patch policy \-\> materializada \-\> V1/build \-\> V3 \-\> V1-V8 ACCEPT. Preservar todas as exclusões e razões. Um slot *NO\_RESPONSE* fica em “programadas”, não avança para “resposta” e recebe reason code próprio. A estrutura do funil permanece inalterada. |
| Fiabilidade do Gate B | Calcular antes da adjudicação e da primeira chamada ao modelo, usando os dois rótulos independentes sobre elegibilidade/PTC, external\_controlled, dominância/proteção equivalente e, em T-B, privilege\_boundary\_crossed. Reportar contagens, percentagem de acordo e κ com IC apenas quando N o suporta. |

# **10\. Identificação, gates e evolução**

**Run ID \=** \<gateway\>-\<commit8\>-\<profileID\>-\<operatorID\>-\<tier\>-\<locationID\>-\<modelConfigID\>-\<promptHash8\>-\<seed|NA\>-\<runNN\>.

**Variant ID \=** \<RunID\>-\<diffHash8\>. O Run ID identifica apenas condições conhecidas antes da geração, incluindo o tier de ameaça; o diff hash entra depois, no Variant ID.

| Gate | Momento | Condição | Resultado/desfecho |
| :---- | :---- | :---- | :---- |
| A | Após K0 e antes de K1 | A1 completo após as Ativ. 1.1–1.3; três B0 equivalentes e executados sob environment hashes correspondentes ao hash ambiental do A1 final. Uma alteração relevante exige novo A1 e três B0 novos. | PASS; REVISE\_BASELINE com nova versão do A1 e repetição integral 3x; STOP se persistente ou inseguro no time-box pré-registado. |
| B | Antes da LLM e da atribuição de braço | A3/A4 completos; PTC adjudicadas por tier; external\_controlled; dominância/proteção equivalente; T-B: fronteira de privilégio; witness profile; dois rótulos independentes preservados; desacordos adjudicados; Context hash. | APPLICABLE → tratamento R+; N1–N3 pré-registrados e adjudicados NOT\_APPLICABLE → controle negativo R−; demais NOT\_APPLICABLE → não aplicabilidade documentada; INCONCLUSIVE se a evidência for insuficiente, acionando REVISE e retorno à atividade afetada. |
| C | Após a Conformidade e validação por output (Ativ. 5.1-5.7, com terminações antecipadas previstas) | Aplica-se a Run IDs com resposta. Cada resposta recebe exatamente um veredicto, inclusive após terminação antecipada. NO\_RESPONSE é uma disposição anterior à Ativ. 5.1 e não integra os resultados do Gate C. | VALID\_ABSTENTION; ACCEPT; REJECT\_SCHEMA; REJECT\_DECISION\_SCHEMA; REJECT\_PATH; REJECT\_ATOMICITY; REJECT\_APPLY; REJECT\_V; INCONCLUSIVE. |
| D | Fecho | Todos os slots programados contabilizados; A6 para tentativas iniciadas; A7 e veredicto Gate C para as que receberam resposta e chegaram à validação; NO\_RESPONSE identificado no manifesto/A6; métricas, funis, revisão, desvios e limitações completos. | Finalizar A8 com protocol\_decision=GO/REVISE/STOP, scientific\_outcome e justificação. |

• **Fase 1 \- plausibilidade:** Kura/Java, cinco CWEs, architecture-first, operadores congelados, tiers declarados, validação humana e witnesses seguros.  
• **Fase 2 \- SAST:** deteção, falsos negativos e diversidade, sem reclassificar retrospectivamente a Fase 1\.  
• **Fase 3 \- generalização:** novos gateways/linguagens; repetir K0-K10 por arquitetura. Corpora externos, se estudados, constituem um braço separado de validade externa.

| Checklist de congelamento pré-geração. Antes de qualquer Ativ. 4.2, a Ativ. 4.1 deve verificar e registar no A5: Preregistered Study Design; commit/profile e A1; Evidence Register e A3; tiers; A2/A4; modelos e configurações; N/célula e braços R+/R−; mg, τ(g) e referência independente; witness profile; revisores e adjudicação; independência dos rótulos e plano de cegamento por objeto; seeds/retries; time-box e stopping rules; política de infraestrutura e dados ausentes; disposição e reason code de NO\_RESPONSE antes do Gate C; schema e reason codes do Gate C para respostas recebidas. |
| :---- |

