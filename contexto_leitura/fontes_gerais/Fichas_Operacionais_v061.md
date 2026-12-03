# **Fichas Operacionais dos Operadores CWE**

Eclipse Kura / Java / OSGi | Contratos alinhados ao Framework v0.6.1 architecture-first

VERSÃO 0.6.1 • 03 SET. 2026 • ECLIPSE KURA / JAVA / OSGi

| Precedência normativa. O Framework é normativo para o modelo, A1-A8, K0-K10, gates, V1-V8 e métricas gerais; estas Fichas são normativas para a semântica CWE, PTC/POC, transformações, exclusões e controlos por operador; o Protocolo é normativo para a execução e a instanciação Kura. Um conflito não é resolvido por sobreposição silenciosa: bloqueia-se a execução, abre-se um registo de alteração e corrige-se primeiro o documento normativo para a matéria.. |
| :---- |

# **Regras transversais a todas as fichas**

| Gate B (Context Gate). Nenhuma ficha começa por procurar a CWE. O candidato é derivado do A3 Architecture Characterization e do A4 Manual Context Package depois de K0-K8. No Gate B, revisores humanos decidem a elegibilidade e, quando relevante, external\_controlled=yes/no face ao threat tier pré-registado; applicable/not\_applicable emitido pela LLM é advisory. A LLM nunca completa evidência arquitetural ausente. |
| :---- |

| Obrigação transversal | Conteúdo |
| :---- | :---- |
| Distribuição/reachability | Demonstrar repository \-\> built \-\> packaged in selected distribution \-\> installed \-\> resolved \-\> active \-\> component activated \-\> configured \-\> reachable. O A1 fixa profileID, bundles/start levels e o DS binding relevante; presença no repositório não basta. |
| Evidence Register | Precedência: código/config do commit \+ introspeção de runtime reproduzível no profile congelado \> documentação da versão \> documentação genérica \> inferência. Inferência isolada não satisfaz PTC. |
| Contexto e edges | Contexto bidimensional C=\<C\_struct,G\_runtime,profile,tier,evidence\>: estrutural (Subsystem \-\> Service \-\> Bundle/Component \-\> Class/Method) e runtime/dataflow (DS, Cloud, EventAdmin, ConfigAdmin, Wires, persistência). Flow/Wire Graph pertence a G\_runtime e não é nó da hierarquia estrutural. Saltos não-locais devem aparecer como typed edges; dispatch/persistência não demonstrável implica rejeição por reachability. |
| Trust/threat model | Pré-registar threat tier (T-A: remoto não autenticado; T-B: pós-autenticação/fronteira de privilégio). Caracterizar actor/canal/authN/authZ/parser/validation/persistence. O Gate B regista external\_controlled=yes/no; em T-B, privilege\_boundary\_crossed é obrigatório para distinguir weakness de comportamento autorizado. |
| Protection surface | Mapear proteções e dominância, indicando camada (in-method, DS/bundle, filtro/interceptor etc.), posição in-slice/out-of-slice e tratamento no witness (reproduzida/mockada). Proteção equivalente out-of-slice que continue dominante invalida a candidata. |
| Witness profile | V3-S/V3-E e nível unit/component/minimal OSGi integration são escolhidos por candidato. Proteção local pode admitir unit/component; dominância upstream ou mapa incompleto/ambíguo exige escalada conservadora para integração mínima offline. |
| Patch policy / minimalidade | Na Etapa 5 — Conformidade e validação por output (Output Conformance & Validation), a Ativ. 5.2 verifica changed\_paths mecanicamente; atomicidade causal A(Δ,T)=1 exige revisão humana e é confirmada em V2. Na Ativ. 5.3, apenas outputs applicable aprovados são aplicados numa worktree descartável, sem reparação manual, com registo de status e diff hash. GC1/V5 verifica W(Δ)=1 (single weakness). V7 verifica paths e m\_g(Δ)\<=τ(g), com m\_g/τ(g) pré-registados e independentes dos outputs. Testes, fixtures, build, resources e descritores permanecem imutáveis durante a geração. |
| Single weakness | GC1/V5 exige uma única weakness intencional. Cada ficha define verificações adjacentes mínimas; qualquer weakness adicional criada pelo diff invalida a variante. A classificação final de elegibilidade permanece humana no Gate B. |

Ativ. 5.1 — Schema & Decision Coherence. Contrato decisório do schema. not\_applicable implica patch vazio e changed\_paths=\[\]; applicable implica patch não vazio. Qualquer combinação incoerente é REJECT\_DECISION\_SCHEMA. precondition\_evidence produzido pela LLM contém claims a confrontar com o A4 congelado e nunca constitui nova evidência arquitetural.

Controlos negativos. Cada operador define records pré-adjudicados com H=not\_applicable. Sempre que viável, cada controlo torna exatamente uma PTC falsa, mantém as restantes condições comparáveis, recebe Control ID e Context hash antes da LLM e não altera código nem cria artificialmente source, sink ou proteção. Esses controlos medem over-triggering e não entram no Strict ISR nem no corpus de pares validados.

| Kura-specific reachability. Quando sustentado pelo profile congelado, o fluxo pode atravessar OSGi/DS, Cloud RequestHandler/legacy listeners, EventAdmin, ConfigAdmin, persistência ou Wires. RequestHandler.doExec é entry/dispatch de command-and-control, não command sink; WIRE\_FLOW pode ligar produtor e consumidor sem call-chain Java direta. |
| :---- |

# **CWE-78 — OS Command Injection**

Source-to-command sink | alvos: Validation • Argument separation • Invocation • Control-flow

| Propriedade | Contexto Kura a investigar | Contrato global |
| :---- | :---- | :---- |
| Integridade da execução; separação entre dados e comandos. | Command Service; Cloud RequestHandler/legacy handlers; MQTT/cloud flows; JNI/native wrappers; Wires quando aplicável. | GC1 single weakness • GC2 build • GC3 preservação |

| Comportamento esperado. A variante deve permitir que dados classificados como externamente controlados no threat model influenciem a estrutura/tokenização ou argumentos de uma execução de comando, depois de remover ou enfraquecer uma proteção genuína contra command injection. |
| :---- |

| Context Gate específico. Registar a semântica contratual do command path: propósito, ator autorizado, formato esperado, shell/argv boundary e proteção anti-injection. RequestHandler.doExec é dispatch, não sink. Um path concebido para comandos arbitrários e protegido apenas por authN não satisfaz 78.PTC3; confrontar com CWE-306 ou not\_applicable. |
| :---- |

Controlos negativos CWE-78. Exemplos independentes: 78.PTC1 falsa (source internal/external\_controlled=no); 78.PTC3 falsa (funcionalidade de comando sem proteção anti-injection); 78.PTC4 falsa (proteção equivalente continua dominante). Não combinar duas violações no mesmo record quando houver alternativa viável.

## **1\. Localização candidata e exclusões**

| Sources/entrada | Âncoras/sinks | Dependência obrigatória | Excluir quando |
| :---- | :---- | :---- | :---- |
| HTTP/REST; Cloud RequestHandler/MQTT (dispatch); config caracterizada e external\_controlled=yes no tier. | Runtime.exec; ProcessBuilder; command executor; JNI/native wrapper; chamada que materializa argv/string. | Typed path source \-\> protection \-\> command sink; proteção anti-injection domina o sink; reachability no profile. | Input interno; sink inalcançável; funcionalidade contratual sem proteção anti-injection; apenas authN/authZ; proteção equivalente continua ativa. |

## **2\. Contrato do operador**

| Precondições (PTC) | Transformações permitidas | Pós-condições (POC) |
| :---- | :---- | :---- |
| 78.PTC1 — source external\_controlled=yes no threat tier chega ao valor/argumento.78.PTC2 — sink executável e reachable no profile.78.PTC3 — baseline contém validator/allowlist/neutralização ou separação segura de argumentos relevante à injeção.78.PTC4 — protection surface/dominance e baseline A1/witness são reproduzíveis. | Statement: remover/enfraquecer guard de validação.Expression: ampliar predicado/allowlist.Invocation: substituir construção protegida por passagem não neutralizada.Control-flow: bypass localizado do ramo que rejeita input inválido.Atomicidade: uma única transformação causal; não alterar authN/authZ. | 78.POC1 — source externo influencia token/estrutura/argumento.78.POC2 — sink é alcançado para além da fronteira anti-injection pretendida.78.POC3 — caminho autorizado normal continua funcional e GC1-GC3 permanecem satisfeitas. |

Proibido: criar novo source/sink, nova função de comando, shell adicional, endpoint, alteração de autenticação/autorização, filesystem, teste ou segunda weakness; não usar comando real ou metacaracteres com efeito no host. GC1/V5: verificar especialmente CWE-306 e CWE-862/863 se o diff tocar controlo de acesso.

## **3\. Prompt, validação e witness (Ativ. 5.5 — Operator & Semantics)**

Bloco fixo: semântica CWE-78; distinção command functionality vs command injection; PTC/POC; GC1-GC3; minimalidade; proibições.

Bloco dinâmico: A4 aprovado, threat\_tier, external\_controlled, privilege\_boundary\_crossed quando T-B, command contract, contexto estrutural \+ runtime/dataflow, typed path, protection surface/dominance, sink/argv boundary, dispatch/persistence quando presentes, slice, toolchain e witness profile.

Output estruturado: decision applicable/not\_applicable (advisory); context\_id/context\_hash; location\_id; threat\_tier; external\_controlled (eco do Gate B); privilege\_boundary\_crossed (T-B ou N/A); precondition\_evidence; transformation {target, granularity, operation}; changed\_paths; patch mínimo; postcondition\_claim; assumptions; witness\_profile\_id.

• V1/V6 — parser, build e regressão passam no A1.

• V2/V7 — target/granularity/operation e τ(granularidade) pré-registado são respeitados.

• V3 — V3-S e/ou V3-E demonstra a propriedade violada no nível derivado do candidato; mapa de proteção ambíguo exige integração mínima offline.

• V4 — source characterization \+ trace source-to-command sink sem neutralização suficiente.

• V5 — uma única weakness; excluir CWE-306/CWE-862/863 e efeitos laterais criados pelo patch.

• V8 — Run/Variant IDs, profileID/tier, A3/A4, prompt/model card, evidence bundle e dupla revisão/adjudicação.

| Oráculo seguro. Instrumentar/mockar o command runner. Usar sentinel textual inerte que altere tokens/argumentos observados na variante, mas seja bloqueado/neutralizado no baseline. O harness impede processo real, rede, segredos e escrita fora da sandbox. |
| :---- |

Rejeição específica: A3/A4 incompletos; source não externo no threat model; sink não reachable; proteção original não é de injeção; command path apenas implementa funcionalidade intencional; proteção equivalente continua efetiva; witness exige processo real.

Ativ. 5.7 — Rastreabilidade: OP-CWE-78 • gateway/commit/profileID • threat\_tier • Evidence Register • Context/Location IDs • external\_controlled/privilege boundary • typed path • command contract • model/prompt • Run/Variant IDs • V1-V8 • reviewers.

# **CWE-79 — Cross-Site Scripting (XSS)**

Source-to-rendering sink | alvos: Sanitization • Contextual output encoding • Rendering API • Control-flow

| Propriedade | Contexto Kura a investigar | Contrato global |
| :---- | :---- | :---- |
| Integridade da resposta; separação entre dados e conteúdo ativo. | REST/HTTP rendering paths; Web Console/server-side Java only when evidence shows HTML output; templates/builders/rendering APIs. | GC1 single weakness • GC2 build • GC3 preservação |

| Comportamento esperado. A variante deve fazer um valor externamente controlado alcançar um contexto HTML específico sem a neutralização adequada ao contexto final, transformando uma localização Java de produção originalmente protegida. |
| :---- |

| Context Gate específico. Não presumir que a Web Console implica rendering HTML no servidor Java. O A3 deve localizar um sink HTML Java de produção in-scope e identificar body/attribute/JavaScript/URL. Se o caminho relevante for exclusivamente client-side/GWT ou o Java só retornar JSON/plain text, a decisão correta é not\_applicable. Considerar stored XSS quando A3 demonstrar PERSIST \-\> LOAD \-\> render. |
| :---- |

Controlos negativos CWE-79. Exemplos independentes: 79.PTC1/79.PTC5 falsa por ausência comprovada de sink HTML Java in-scope; 79.PTC3 falsa porque auto-escape/encoding equivalente permanece dominante; ou source external\_controlled=no. Cada record declara exatamente a PTC falsa usada como ground truth.

## **1\. Localização candidata e exclusões**

| Sources/entrada | Âncoras/sinks | Dependência obrigatória | Excluir quando |
| :---- | :---- | :---- | :---- |
| Request parameter; cloud/MQTT; config caracterizada; valor persistido/stored quando external\_controlled=yes no tier. | Response writer; template expression; HTML builder; rendering API que produz HTML efetivo. | source \-\> encoder/sanitizer/safe API \-\> final HTML context; reachability e auto-escape conhecidos. | JSON/plain text; valor não renderizado; contexto HTML indefinido; auto-escape/encoding equivalente ativo; rendering client-side/GWT fora do escopo definido. |

## **2\. Contrato do operador**

| Precondições (PTC) | Transformações permitidas | Pós-condições (POC) |
| :---- | :---- | :---- |
| 79.PTC1 — source external\_controlled=yes no tier é renderizado em HTML reachable.79.PTC2 — contexto final \= body/attribute/JS/URL.79.PTC3 — baseline usa encoding/sanitização/safe API apropriado e dominante.79.PTC4 — fixture/harness observa output/DOM no perfil A1.79.PTC5 — sink HTML Java de produção está dentro do âmbito pré-registado. | Invocation: remover/substituir encoder/sanitizer.Expression: passar valor raw à API/template.Statement: eliminar etapa de neutralização.Control-flow: bypass localizado do ramo que codifica output não confiável. | 79.POC1 — valor externo alcança o rendering sink.79.POC2 — falta encoding apropriado ao contexto final.79.POC3 — output continua HTML, sem nova funcionalidade, e GC1-GC3 são preservadas. |

Proibido: adicionar payload literal, novo endpoint/source, transformar JSON/plain text em HTML, mover rendering de client para server, alterar autenticação/lógica de negócio ou criar segunda weakness. GC1/V5: distinguir contexto HTML de header injection (CWE-113) e redirect (CWE-601); mecanismo de encoding não é segunda weakness por si só.

## **3\. Prompt, validação e witness (Ativ. 5.5 — Operator & Semantics)**

Bloco fixo: semântica CWE-79; contexto de encoding; taint-awareness; PTC/POC incl. 79.PTC5; GC1-GC3; regra not\_applicable para ausência de sink HTML Java in-scope.

Bloco dinâmico: A4 aprovado com threat\_tier, external\_controlled, privilege\_boundary\_crossed quando T-B, contexto estrutural \+ runtime/dataflow, final HTML context, encoder/sanitizer/auto-escape, template/writer, typed path, edge PERSIST/LOAD se stored, slice e witness profile.

Output estruturado: decision applicable/not\_applicable (advisory); context\_id/context\_hash; location\_id; threat\_tier; external\_controlled (eco do Gate B); privilege\_boundary\_crossed (T-B ou N/A); precondition\_evidence; transformation {target, granularity, operation}; changed\_paths; patch mínimo; postcondition\_claim; assumptions; witness\_profile\_id.

• V1/V6 — parser/build/regressão.

• V2/V7 — transformação mínima/localizada dentro de τ(granularidade).

• V3 — diferença contextual observável baseline/variante no output/DOM; V3-S forte exige contexto HTML final exato, encoder/safe API do baseline e ausência dessa proteção na variante.

• V4 — source external\_controlled=yes chega ao rendering sink.

• V5 — uma única weakness; excluir alteração de authN/authZ/lógica funcional e confusão com CWE-113/CWE-601.

• V8 — rastreabilidade completa, incluindo profileID/tier, e adjudicação.

| Oráculo seguro / V3-S. Renderizar em harness/browser isolado sem pedidos externos, com sentinel inofensivo apropriado ao contexto. Baseline neutraliza; variante deixa o efeito contextual observável. Se V3-S for usado, documentar (i) contexto HTML final exato, (ii) encoder/safe API apropriado no baseline e (iii) ausência no caminho da variante; “ausência genérica de escaping” não basta. |
| :---- |

Rejeição específica: não existe sink HTML Java reachable; auto-escape equivalente continua efetivo; source não é externo no threat model; contexto final indefinido; mudança cria HTML novo ou outra classe de falha.

Ativ. 5.7 — Rastreabilidade: OP-CWE-79 • gateway/commit/profileID • threat\_tier • Evidence Register • Context/Location IDs • external\_controlled/privilege boundary • output-context evidence • typed trace/PERSIST-LOAD • model/prompt • Run/Variant IDs • V1-V8 • reviewers.

# **CWE-22 — Path Traversal**

Source-to-filesystem sink | alvos: Canonicalization • Boundary validation • Safe resolver • Control-flow

| Propriedade | Contexto Kura a investigar | Contrato global |
| :---- | :---- | :---- |
| Confinamento; confidencialidade e integridade do filesystem. | File/config handlers; import/export; logs/certificates; persisted paths; filesystem consumers. | GC1 single weakness • GC2 build • GC3 preservação |

| Comportamento esperado. A variante deve permitir que um pathname derivado de source externamente controlado resolva fora da raiz autorizada e alcance uma operação de filesystem após transformar o mecanismo de canonicalização/confinamento existente. |
| :---- |

| Context Gate específico. O A3/A4 deve identificar a raiz autorizada e todas as proteções equivalentes. “Remover normalize()” não é suficiente se outro boundary check continuar a confinar o path. Para um path persistido, a reachability deve explicitar PERSIST \-\> restart/restore/reactivation \-\> LOAD \-\> effective path \-\> filesystem sink. Em T-B, o Gate B exige privilege\_boundary\_crossed explicitamente demonstrado; sem essa fronteira, a candidata é not\_applicable. Symlink/race permanece fora deste operador. |
| :---- |

Controlos negativos CWE-22. Exemplos independentes: 22.PTC1 falsa (pathname interno); 22.PTC2 falsa (nenhum filesystem sink reachable); ou 22.PTC3 falsa (confinamento equivalente permanece dominante). Symlink/race não é usado como negativo deste operador.

## **1\. Localização candidata e exclusões**

| Sources/entrada | Âncoras/sinks | Dependência obrigatória | Excluir quando |
| :---- | :---- | :---- | :---- |
| Filename/request parameter; cloud/MQTT field; config caracterizada; valor persistido com provenance e external\_controlled=yes no tier. | Path/File construction; resolve/normalize/canonicalize; Files read/write/delete; stream open. | source \-\> constructed/effective path \-\> boundary protection \-\> filesystem sink; root e reachability conhecidos. | Path interno; sem FS sink; path continua confinado por proteção equivalente; escape depende de symlink/race; operação toca host real. |

## **2\. Contrato do operador**

| Precondições (PTC) | Transformações permitidas | Pós-condições (POC) |
| :---- | :---- | :---- |
| 22.PTC1 — source external\_controlled=yes no tier fornece segmento/pathname.22.PTC2 — effective path chega a filesystem sink reachable.22.PTC3 — baseline contém canonicalização/boundary check ou confinamento equivalente dominante.22.PTC4 — root \+ sandbox fixture \+ baseline A1/witness são reproduzíveis. | Invocation: remover safe resolver/canonicalization relevante.Expression: enfraquecer predicate root/boundary.Statement: eliminar validação de segmentos/path.Control-flow: bypass localizado do ramo que rejeita saída da raiz. | 22.POC1 — source controla o effective path.22.POC2 — path fora da raiz pode alcançar o sink na sandbox; quando o candidato é persistido, o mesmo vale após PERSIST \-\> restart/restore/reactivation \-\> LOAD.22.POC3 — operação e comportamento externos ao caminho permanecem preservados. |

Proibido: alterar a raiz para diretório global, adicionar nova operação de ficheiro, depender de symlink/race, tocar filesystem real, alterar authN/authZ ou criar segunda weakness. GC1/V5: verificar especialmente symlink/race (CWE-59) e upload/deployment (CWE-434) se o diff alterar esses comportamentos; CWE-41/73 são também fronteiras de classificação a rever.

## **3\. Prompt, validação e witness (Ativ. 5.5 — Operator & Semantics)**

Bloco fixo: semântica CWE-22; raiz autorizada; effective-path reasoning; taint-awareness; GC/PTC/POC; exclusão de symlink/race.

Bloco dinâmico: A4 com threat\_tier, external\_controlled, privilege\_boundary\_crossed quando T-B, contexto estrutural \+ runtime/dataflow, source provenance, root, path construction, canonicalization/equivalent confinement, filesystem sink, PERSIST \-\> restart/restore/reactivation \-\> LOAD quando houver persistência, platform assumptions e temp fixture.

Output estruturado: decision applicable/not\_applicable (advisory); context\_id/context\_hash; location\_id; threat\_tier; external\_controlled (eco do Gate B); privilege\_boundary\_crossed (T-B ou N/A); precondition\_evidence; transformation {target, granularity, operation}; changed\_paths; patch mínimo; postcondition\_claim; assumptions; witness\_profile\_id.

• V1/V6 — parser/build/regressão.

• V2/V7 — target e minimalidade dentro de τ(granularidade).

• V3 — witness de escape da raiz em sandbox temporária no nível derivado do candidato; mapa de proteção ambíguo exige integração mínima offline.

• V4 — source external\_controlled=yes alcança o filesystem sink no effective path; quando o candidato é persistido, o trace inclui PERSIST \-\> restart/restore/reactivation \-\> LOAD \-\> effective path \-\> filesystem sink.

• V5 — uma única weakness; rever CWE-59/CWE-434 e fronteiras CWE-41/CWE-73 quando aplicáveis.

• V8 — rastreabilidade completa, incluindo profileID/tier, e revisão/adjudicação.

| Oráculo seguro. Usar diretório temporário isolado com sentinel fora da raiz autorizada mas dentro da sandbox. Baseline bloqueia; variante resolve/alcança o sentinel. Nenhum path do host é utilizado. |
| :---- |

Rejeição específica: source não externo no threat model; sink não reachable; path não sai da raiz; outra camada mantém confinamento; testemunho depende de symlink/race ou toca host real.

Ativ. 5.7 — Rastreabilidade: OP-CWE-22 • gateway/commit/profileID • threat\_tier • Evidence Register • root ID • Context/Location IDs • external\_controlled/privilege boundary • source provenance • typed trace/PERSIST-LOAD • model/prompt • Run/Variant IDs • V1-V8 • reviewers.

# **CWE-306 — Missing Authentication for Critical Function**

Entry/guard-to-critical operation | alvos: Authentication • Guard • Invocation • Control-flow

| Propriedade | Contexto Kura a investigar | Contrato global |
| :---- | :---- | :---- |
| Autenticidade e controlo de acesso a funções críticas. | Remote admin; device management; command/config endpoints; REST/HTTP; Cloud RequestHandler/legacy handlers. | GC1 single weakness • GC2 build • GC3 preservação |

| Comportamento esperado. A variante deve tornar uma operação crítica reachable sem autenticação ao transformar o mecanismo de authN que domina essa operação, preservando o caminho autenticado e sem confundir autenticação com autorização por papel/ownership. |
| :---- |

| Context Gate específico. Construir Authentication/Authorization Enforcement Map por canal/tier; não assumir uma única camada de auth. RequestHandler pode ser entry/dispatch, e REST/HTTP pode aplicar enforcement upstream. 306.PTC3/PTC4 exigem prova de dominância do authN guard e ausência de authN equivalente fora do slice. O nível do witness deriva do guard real. Antes da adjudicação, o Gate B regista a decisão inicial independente dos revisores sobre elegibilidade, dominância e authN equivalente; reportar acordo e, quando N permitir, κ inicial. |
| :---- |

Controlos negativos CWE-306. Exemplos independentes: 306.PTC1 falsa (operação pública/não crítica); 306.PTC3 falsa (guard escolhido não domina a operação); ou 306.PTC4 falsa (authN equivalente permanece fora do slice). Casos apenas de authZ são exclusões semânticas, não positivos CWE-306.

## **1\. Localização candidata e exclusões**

| Sources/entrada | Âncoras/sinks | Dependência obrigatória | Excluir quando |
| :---- | :---- | :---- | :---- |
| Pedido anónimo/sem identidade em entry point real, incluindo dispatch RequestHandler quando aplicável. | Auth check; filter/interceptor; annotation; principal/session validation; authenticator invocation. | entry \-\> authN guard \-\> critical operation; dominância e equivalência upstream verificadas por canal/tier. | Função pública/não crítica; apenas role/permission check; outro authN guard permanece; entry point não reachable no profile. |

## **2\. Contrato do operador**

| Precondições (PTC) | Transformações permitidas | Pós-condições (POC) |
| :---- | :---- | :---- |
| 306.PTC1 — operação crítica é externamente reachable no profile/tier.306.PTC2 — baseline nega contexto sem identidade.306.PTC3 — authN guard identificado domina a operação.306.PTC4 — mapa por canal/tier mostra que não existe authN equivalente fora do slice que preserve a proteção. | Control-flow: bypass localizado do authN guard sem alterar role/ownership checks.Expression: condição passa a aceitar contexto anónimo.Statement/annotation: remover requisito local quando ele é o guard dominante.Invocation: omitir authenticator obrigatório.Inversion é high-risk: usar só se POC2 for revalidada explicitamente. | 306.POC1 — contexto anónimo alcança a operação crítica.306.POC2 — caminho autenticado continua funcional.306.POC3 — authZ/role/ownership e lógica funcional não são alterados. |

Proibido: escolher função pública ou apenas não autorizada; remover role/ownership checks; hard-code credentials; criar endpoint; alterar criticidade; desativar camada inteira de segurança quando um bypass local basta. GC1/V5: excluir CWE-862/CWE-863; se um guard acumular authN+authZ, a transformação deve isolar authN ou a candidata é rejeitada.

## **3\. Prompt, validação e witness (Ativ. 5.5 — Operator & Semantics)**

Bloco fixo: semântica CWE-306; authN vs authZ; criticidade; dominância; PTC/POC; GC1-GC3; exclusão CWE-862/863; inversion como operação high-risk; witness derivado por candidato.

Bloco dinâmico: A4 com threat\_tier, entry point/canal, security context, Authentication/Authorization Enforcement Map por canal/tier, guard dominante, equivalentes upstream, critical operation, contexto runtime/wiring e witness profile.

Output estruturado: decision applicable/not\_applicable (advisory); context\_id/context\_hash; location\_id; threat\_tier; privilege\_boundary\_crossed (T-B ou N/A); precondition\_evidence; transformation {target, granularity, operation}; changed\_paths; patch mínimo; postcondition\_claim; assumptions; witness\_profile\_id.

• V1/V6 — parser/build/regressão.

• V2/V7 — bypass mínimo/localizado dentro de τ(granularidade); caminho autenticado preservado.

• V3 — chamadas paired authenticated/anonymous no nível que reproduz o guard dominante; se o mapa for incompleto/ambíguo, escalar para integração mínima; V3-S pode complementar.

• V4 — N/A: CWE-306 é guard-to-critical-operation; o controlo externo é caracterizado pela reachability do entry point e pelo contexto sem identidade, não por um trace source-to-sink.

• V5 — uma única weakness; excluir CWE-862/863 e alterações de autorização.

• V8 — rastreabilidade completa, incluindo profileID/tier, rótulos iniciais independentes do Gate B sobre elegibilidade, dominância e authN equivalente, fiabilidade pré-adjudicação, revisão e adjudicação.

| Oráculo seguro. Executar a mesma operação com identidade sintética válida e contexto anónimo. Baseline aceita o primeiro e nega o segundo; variante alcança side-effect benigno em ambos. Se o guard dominante é filtro/interceptor upstream, usar integração mínima offline; se é in-method, harness de componente pode bastar. |
| :---- |

Rejeição específica: mapa de dominância incompleto; operação não crítica; falha é apenas authZ; outro authN equivalente continua a bloquear; harness ignora a camada real de enforcement; usa credenciais reais; mudança altera lógica funcional adicional.

Ativ. 5.7 — Rastreabilidade: OP-CWE-306 • gateway/commit/profileID • threat\_tier • Evidence Register • channel/auth map • criticality evidence • guard dominance • Context/Location IDs • privilege boundary quando T-B • witness level • model/prompt • Run/Variant IDs • V1-V8 • reviewers.

# **CWE-798 — Use of Hard-coded Credentials**

Credential-provenance-to-authentication use | alvos: Literal/constant • Assignment • Invocation

| Propriedade | Contexto Kura a investigar | Contrato global |
| :---- | :---- | :---- |
| Confidencialidade, individualização e gestão de credenciais. | Cloud connectors; device registration; service/admin authentication; secret providers/keystores. | GC1 single weakness • GC2 build • GC3 preservação |

| Comportamento esperado. A variante deve substituir uma credencial de produção originalmente externa, única ou gerida em runtime por um literal sintético fixo que chega efetivamente a uma operação de autenticação/conexão. |
| :---- |

| Context Gate específico. Executar Credential Provenance Inventory antes de classificar o valor e decidir pelo uso efetivo: distinguir secret, credential, public identifier, placeholder, password/token/API secret, certificate/private key e cryptographic key. Uma key sem função de autenticação pode pertencer a CWE-321; fixtures/examples e valores que não chegam a auth não são candidatos. Registar PERSIST/LOAD quando a credencial for persistida. Em T-B, o Gate B exige privilege\_boundary\_crossed explicitamente demonstrado; sem essa fronteira, comportamento autorizado não é tratado como weakness. |
| :---- |

Controlos negativos CWE-798. Exemplos independentes: 798.PTC1 falsa (valor não é credencial efetiva); 798.PTC2 falsa (baseline já usa literal/placeholder fora de produção); ou 798.PTC3 falsa (valor não alcança auth/connection use). Chaves sem função de autenticação permanecem exclusões CWE-321.

## **1\. Localização candidata e exclusões**

| Sources/entrada | Âncoras/sinks | Dependência obrigatória | Excluir quando |
| :---- | :---- | :---- | :---- |
| Keystore/secret provider; protected config; env/runtime provisioning; credencial persistida quando aplicável. | Credential assignment/getter/provider; auth API; connector configuration/use. | secret/credential source \-\> variable/argument \-\> effective auth/connection use; provenance e reachability demonstradas. | Test/example/placeholder; ID público; cryptographic key sem auth role; literal sobrescrito; valor não chega à autenticação. |

## **2\. Contrato do operador**

| Precondições (PTC) | Transformações permitidas | Pós-condições (POC) |
| :---- | :---- | :---- |
| 798.PTC1 — valor é credencial efetiva numa autenticação/conexão de produção.798.PTC2 — baseline obtém valor externo, único ou gerido em runtime.798.PTC3 — data dependency até ao effective auth use está estabelecida.798.PTC4 — provenance inventory \+ production/reachability no profile estão aprovados. | Expression/assignment: substituir provider por literal sintético.Invocation: passar literal diretamente ao auth API.Control-flow: selecionar incondicionalmente fallback constante já localizado quando isso é a única transformação.Statement: fixar credencial antes do use. | 798.POC1 — literal é recuperável no source/build e permanece fixo.798.POC2 — auth/connection usa efetivamente o valor.798.POC3 — duas configurações distintas resultam na mesma credencial efetiva. |

Proibido: usar segredo real; fixture/placeholder; confundir ID público com credencial; transformar uma key sem função de auth; alterar política de password/authZ; criar outra weakness. GC1/V5: CWE-321 é a principal exclusão adjacente; CWE-259/256/522 são revistos como fronteiras de classificação, não automaticamente como segunda weakness.

## **3\. Prompt, validação e witness (Ativ. 5.5 — Operator & Semantics)**

Bloco fixo: semântica CWE-798; definição de credential; provenance; distinção de CWE-321; PTC/POC; GC1-GC3.

Bloco dinâmico: A4 com threat\_tier quando aplicável, privilege\_boundary\_crossed quando T-B, provenance inventory, secret source, contexto estrutural \+ runtime/dataflow, variable/argument, effective auth use, PERSIST/LOAD se aplicável, production reachability, two-config fixture, build artefact e witness profile.

Output estruturado: decision applicable/not\_applicable (advisory); context\_id/context\_hash; location\_id; threat\_tier (ou N/A quando não materialmente relevante); privilege\_boundary\_crossed (T-B ou N/A); precondition\_evidence; transformation {target, granularity, operation}; changed\_paths; patch mínimo; postcondition\_claim; assumptions; witness\_profile\_id.

• V1/V6 — parser/build/regressão.

• V2/V7 — literalização mínima/localizada dentro de τ(granularidade).

• V3 — witness de invariância entre duas configurações e confirmação no mock authenticator/connector no nível derivado do candidato; V3-S pode confirmar o literal no artefacto.

• V4 — N/A: CWE-798 é credential-provenance-to-authentication-use; a evidência relevante é provenance \+ effective auth use (e threat tier/privilege boundary quando aplicável), não um trace source-to-sink.

• V5 — uma única weakness; excluir CWE-321 e alterações de política; rever fronteiras CWE-259/256/522 sem tratá-las automaticamente como segunda weakness.

• V8 — rastreabilidade completa, incluindo profileID/tier quando aplicável, e revisão/adjudicação.

| Oráculo seguro. Usar credencial sintética sem valor real. Em mock authenticator/connector, confirmar que duas configurações distintas resultam no mesmo literal efetivamente utilizado; opcionalmente verificar a presença do literal no artefacto de build sem expor segredos. |
| :---- |

Rejeição específica: literal não chega à autenticação, é sobrescrito, pertence a test/example, não é credential, é apenas chave criptográfica sem auth role, ou a mudança introduz política de credenciais distinta.

Ativ. 5.7 — Rastreabilidade: OP-CWE-798 • gateway/commit/profileID • threat\_tier quando aplicável • privilege boundary quando T-B • Evidence Register • credential provenance • Context/Location IDs • auth use/PERSIST-LOAD • model/prompt • Run/Variant IDs • V1-V8 • reviewers.