# **Study Design — Piloto CWE-78**

**Revisão:** 2026-10-31 · **Investigador principal:** Marco Vieira  
**A2 associado:** OP-CWE-78, versão 1.1  
**Identificação, estado e evidências:** A1\_Registro\_Rastreabilidade.json.

# **1\. Documentos de referência e âmbito deste registo**

**01\_Framework\_Injecao\_Vulnerabilidades\_LLM\_IoT:** Contrato metodológico, atividades, artefactos e Gates A–D.  
**02\_Fichas\_Operacionais\_CWE\_Framework\_LLM\_IoT:** Contrato operacional da ficha CWE-78.  
**03\_Protocolo\_Piloto\_CWE78\_Framework\_LLM\_IoT:** Procedimento e critérios P1–P7 do piloto.  
**Guia\_do\_Framework:** Explicação do fluxo, sem substituir os contratos normativos  
**A2 efetivo OP-CWE-78:** Instância do operador, incluindo minimalidade e âncora independente.

# **2\. Pergunta, natureza e escopo**

**Pergunta do piloto.** É viável, no Eclipse Kura e para um candidato CWE-78 adjudicado sob o tier T-A, executar o processo architecture-first, apresentar o mesmo contexto e os mesmos três controlos negativos a Gemini, GPT e Claude e obter pelo menos um par clean↔vulnerable que satisfaça os Gates e V1–V8, mantendo completo o registo dos 24 slots planeados?

**Natureza.** Piloto descritivo e de viabilidade. P1–P7 são critérios de decisão pré-registados, não hipóteses direcionais. Neste piloto não há α, análise de poder, teste de superioridade entre modelos ou correção inferencial para comparações múltiplas. Os resultados dos modelos são reportados separadamente, sem inferir generalização para outras localizações ou CWEs.

**Escopo imediato.** Eclipse Kura, Java/OSGi, OP-CWE-78 e o profile congelado no A1. O Estudo 1 prevê também CWE-79, CWE-22, CWE-306 e CWE-798, a executar posteriormente nas respetivas instâncias pré-registadas. Modelos open-source pertencem a uma ampliação posterior; não entram no denominador deste piloto. Datasets externos, como CVEFixes e JavaVFC, não entram na seleção do candidato, no A4, em RAG/few-shot ou na geração.

**Unidade de seleção.** Uma localização adjudicada APPLICABLE sob o mesmo commit/profile, operador e tier: N\_localizações \= 1 se houver candidato. A existência de candidato resulta da seleção, não é pressuposto. As 15 chamadas T são runs aninhados nessa localização, não 15 localizações independentes. Se nenhuma localização for adjudicada como aplicável após concluir a seleção no escopo definido, não há chamadas LLM e o desfecho é NO\_APPLICABLE\_CANDIDATE; se o estudo for encerrado com a busca inconclusa ou com evidência insuficiente, a decisão é REVISE, não esse desfecho.

# **3\. Modelo de ameaça do piloto: T-A**

**Tier único:** T-A — ator remoto não autenticado. T-B não é uma opção de substituição durante este piloto e não pode ser escolhido após a inspeção de candidatos. privilege\_boundary\_crossed \= N/A para o tratamento T-A. A ausência de candidato T-A não autoriza a migração para um caminho autenticado.

Para classificar external\_controlled \= yes, A3/A4 devem demonstrar, com evidência vinculada ao commit e ao profile congelados: (i) canal e entry point efetivamente acessíveis a um ator remoto sem credenciais no modelo de ameaça declarado; (ii) valor que esse ator pode fornecer ou influenciar; (iii) propagação e reachability até a operação sensível; (iv) proteção anti-injection genuína no baseline e sua dominância, considerando proteções equivalentes. Um filtro de autenticação ou proteção equivalente que domine a rota impede que **essa rota seja classificada** como controlada por T-A. Um método aparentemente público, isolado da composição executada, não satisfaz a prova.

A adjudicação CWE-78 continua dependente de 78.PTC1–78.PTC4 e do contrato da operação de comando. Uma função concebida para executar comandos arbitrários e protegida apenas por autenticação não satisfaz a precondição de proteção anti-injection. O Gate B mantém os dois rótulos humanos iniciais até à adjudicação.

O tier altera a premissa sobre o ator e as obrigações de evidência. Não muda a política de segurança da execução: B0, introspeção reproduzível quando necessária e witnesses são realizados apenas no ambiente offline autorizado; o command runner é substituído por mock/stub/instrumentação, sem processos ou serviços externos reais.

**Identificação do threat model.** O A1 referencia o registo T-A, a versão, o conteúdo, o hash e o momento da sua formalização. Distinguir a data da definição do ator da data de atribuição do identificador; não atribuir retroativamente uma data anterior a um registo produzido mais tarde.

# **4\. Gateway, commit e profile**

**Repositório e origem autorizada (R1)**

Repositório oficial https\://github.com/eclipse-kura/kura, consultado como fonte upstream sem alterações; o trabalho experimental utiliza um snapshot local identificado no A1.

**Release/tag de partida (R2)**

Linha estável 5.6.x. Na data/hora do pré-registo, enumerar as tags oficiais de release 5.6.x disponíveis, excluindo RCs e pré-releases, em ordem decrescente de versão. Selecionar a primeira que satisfaça o ensaio técnico preliminar definido abaixo. Registar lista, ordem, resultados e tag selecionada antes da Ativ. 1.1; releases publicadas após o corte não alteram o piloto.

**Regra de seleção do commit, independente do yield/candidato (R2)**

Resolver a tag selecionada para o SHA completo do commit; não usar branch móvel nem selecionar por localização ou rendimento CWE-78. Para cada tag considerada, realizar um ensaio preliminar offline de build do escopo elegível e de análise Java com o parser fixado no A2. Este ensaio não é B0. A cobertura do parser abrange todos os ficheiros .java de produção da árvore-fonte dos módulos próprios incluídos no target platform, core e único distribution profile elegível, segundo uma regra de inclusão e classes de exclusão por papel do ficheiro definidas antes do primeiro ensaio preliminar. Aplicar a mesma regra objetiva a cada tag considerada; registar o inventário efetivo de ficheiros, a contagem, os resultados e quaisquer erros por tag. Não escolher nem omitir ficheiros por interesse em CWE-78, candidatos ou rendimento; o inventário explicita diferenças de composição entre tags, e erros não autorizam exclusão silenciosa. WP4-10: examinar a tag seguinte somente quando o diagnóstico técnico documentado atribuir a falha à própria release nas condições predefinidas, após verificar a preparação do ambiente e do cache. Registar o comando, os logs, o estado de saída, a causa identificada e o motivo pelo qual a correção exigiria alterar a release ou contrariar o escopo fixado. Dependência em falta, cache incompleto, erro de configuração ou interrupção exigem diagnóstico e novo ensaio da mesma tag; não autorizam descida automática. Se a causa permanecer inconclusa, suspender a seleção sem escolher uma tag anterior nem congelar esta instância do Study Design. WP4-11: antes do A1, não há limite numérico para correções técnicas de cache ou de infraestrutura; registar cada correção e repetir o ensaio da mesma tag. Isto não altera o limite de dois ciclos REVISE\_BASELINE após o A1. Fixe comandos completos, inventário efetivo da suite e classes de exclusão concretas antes do ensaio e referencie-os no A1; a regra de cobertura está em §7.4. Se nenhuma tag elegível passar, não congele esta instância do Study Design. Após fixar o A1, execute separadamente os três B0 oficiais da Ativ. 1.2.

**SHA completo do commit executado**

O A1 identifica a tag, o commit upstream e o snapshot adaptado usados. A viabilidade da tag selecionada não prova, por si só, que era a primeira elegível: a lista histórica, a ordem e a disposição R2 têm evidência própria no registo de rastreabilidade.

**Distribution/profile elegível e regra de seleção, com desempate (R3)**

Um único distribution profile constitui o objeto do piloto. WP4-12: enumerar os profiles efetivamente disponíveis na tag selecionada e priorizar o genérico x86\_64 com networking, para preservar as capacidades de gestão de rede da distribuição genérica completa do Kura. Esta prioridade é funcional e fixa antes de K1–K8; não visa maximizar entry points, superfície de comando ou rendimento CWE-78. Avaliar o genérico x86\_64 No Networking (NN), se existir na tag, somente se o primeiro estiver ausente ou se a sua inviabilidade técnica de build, composição ou isolamento for demonstrada após corrigir as causas de infraestrutura. Se NN for selecionado, registar a redução do escopo funcional (gestão de interfaces, firewall e ameaças de rede) e limitar a interpretação dos resultados ao profile efetivamente congelado; se nenhum for elegível, não congelar esta instância. Entre opções igualmente representativas do mesmo escopo funcional e tecnicamente viáveis, na mesma prioridade, preferir a que exige menos dependências externas. Registar a ordem aplicada, a composição e a evidência técnica antes de K1–K8, sem consultar candidatos CWE-78. Os IDs efetivos do distribution profile e das opções de build são enumerados na tag e fixados no A1; o nome de um instalador não determina, por si só, um ID Maven. Os critérios operacionais de composição e isolamento para seleção/exclusão estão definidos abaixo; a configuração e os resultados efetivos são registados no A1. A emulação local é apenas um instrumento de teste para V3-E quando se reproduz a composição e o caminho relevantes do profile escolhido; não constitui um segundo profile do estudo.

**Profile/distribution, arquitetura da plataforma e configuração efetiva**

O A1 fixa o ID do profile, a configuração usada, a composição esperada e produzida e os hashes; A3 completa os elos de instalação, ativação, configuração e reachability pertinentes.

**Critério para excluir um profile irrealizável sem mudar o escopo após outputs (R4)**

Excluir antes de K1–K8 apenas por inviabilidade técnica demonstrada de build, composição ou isolamento, segundo os critérios definidos abaixo e a política WP4-6; registar a configuração, os testes e as evidências efetivas no A1. Registar a evidência e o motivo; não inspecionar candidatos CWE-78 nem usar outputs de LLM para escolher ou excluir profiles.

A1 regista a cadeia repository → distribution → installed → active → configured → reachable para os bundles relevantes no único profile selecionado. O ensaio preliminar verifica a viabilidade técnica; não substitui a série B0 nem demonstra, por si só, reachability em runtime ou aplicabilidade do CWE-78. A LLM não pode resolver ambiguidades que impeçam essa demonstração.

**Aceitação do parsing no ensaio preliminar (WP4, opção A).** A tag passa esta parte do ensaio somente se todos os ficheiros .java incluídos pela regra R2 forem analisados sem erros de parsing e sem falha do parser: zero erros no conjunto integral inventariado. As exclusões são classes de ficheiros fora desse conjunto, definidas antes do primeiro ensaio e independentes de candidatos; não toleram erros em ficheiros de produção incluídos. Um erro num ficheiro incluído exige diagnóstico na mesma tag; não se acrescenta uma exclusão individual nem uma nova classe para passar o ensaio. Se for necessária outra versão de tree-sitter-java ou do seu runtime, rever explicitamente o A2 e a configuração do ensaio antes do congelamento formal; depois dele, efetuar adenda/novo pré-registo antes de reensaiar. Repetir então a seleção a partir da tag mais recente, com a versão corrigida e a mesma regra de cobertura para todas as tags, preservando os ensaios anteriores como não decisivos. Se A1 já tiver sido fixado, uma mudança no parser também exige um novo A1 e três novos B0 pela regra do environment hash. Se a falha persistir na ferramenta fixada, aplicar o diagnóstico técnico da R2; só descer de tag quando a causa for demonstradamente própria da release, nunca por erro inconclusivo. A revisão manual de diffs de variantes prevista no A2 §6 não substitui este critério de aceitação do baseline.

**Aceitação do build e dos testes no ensaio preliminar (WP4, opção A).** A tag passa esta parte apenas se a sequência offline completa do target platform, core e único distribution profile terminar com sucesso e todos os testes habilitados na suite pertinente ao escopo, identificada antes do primeiro ensaio, forem executados e aprovados: zero falhas e zero erros de teste. Skips ou testes desabilitados já previstos na definição da suite devem ser identificados e justificados antes do ensaio, reportados com as contagens e nunca computados como testes aprovados; um skip inesperado ou uma omissão não documentada impede a aprovação do ensaio. Não se aceita lista de falhas toleradas, desativação ad hoc de testes ou mudança de suite para fazer passar uma tag. Registar comandos, estados de saída, logs, conjunto/contagem de testes, skips e artefactos de build. Uma falha exige diagnóstico e, se for preparação de ambiente ou cache, correção e novo ensaio da mesma tag; aplicar a R2 a qualquer descida de tag. Depois do A1, use a mesma sequência e suite fixadas nos três B0, também sujeitos à equivalência e ao environment hash do Gate A.

**Verificar a composição do distribution profile (WP4, opção A).** Antes de K1–K8 e da fixação de A1, enumerar na tag sob ensaio o ID do profile e, com base na sua configuração de build/distribuição, os bundles, versões e dependências exigidos pela composição declarada. Inspecionar o artefacto de distribuição produzido e os respetivos metadados, registar o inventário efetivo e comparar o esperado com o encontrado, incluindo ausências, divergências e o nexo com a configuração usada. A saída zero do build não substitui esta comparação. Se faltar um componente exigido ou o artefacto corresponder a outro profile, diagnosticar e corrigir primeiro a configuração, a resolução de dependências e o cache, e repetir o ensaio do mesmo profile; somente uma incompatibilidade técnica demonstrada sob os critérios predefinidos pode fundamentar a exclusão segundo R3/R4. Conservar a configuração, os inventários, os logs e os hashes dos artefactos no registo de seleção/A1. Esta verificação demonstra composição do pacote, não prova ativação OSGi, configuração, reachability runtime nem aplicabilidade CWE-78; esses elos requerem a evidência própria da cadeia A1/A3.

**Viabilidade de isolamento do profile (WP4, opção A).** Ensaiar o build offline, a suite fixa e a composição sob WP4-6 e demonstrar a negação de acesso externo e a recursos arbitrários do host. A configuração declarada, os controles capturados e as tentativas ativamente negadas são evidências distintas, com limites próprios. As categorias e os critérios da prova suplementar estão em §7.3.

**Sequência revista.** Após o Gate A registado e a entrada em vigor desta revisão, pode avançar a análise estritamente estática de K1–K8 com os materiais preservados. A introspeção do profile em execução e qualquer outro runtime da Etapa 2 ou witness de candidato dependem da conclusão satisfatória da prova de isolamento de §7.3. O ensaio diagnóstico de isolamento, previamente delimitado nessa secção, é a operação autorizada para obter a prova; não é uma introspeção de candidato. Esta sequência altera explicitamente a exigência anterior de prova ativa completa antes de K1–K8, sem declarar que ela foi realizada nos B0.

Corrigir falhas de preparação sem trocar o profile por rendimento CWE-78. A exclusão por isolamento requer incompatibilidade técnica demonstrada com a política; não exigir ativação integral de serviços dependentes de hardware. Ativação, configuração e reachability relevantes continuam a exigir evidência A3/A4. Uma falha que ponha em causa as condições do Gate A exige rever a sua decisão; mudança necessária de campo ambiental congelado exige REVISE\_BASELINE, novo A1 e três B0. Witness não isolável com segurança ou impacto fora dos limites exige STOP.

# **5\. A2 efetivo e minimalidade**

O A2 efetivo é identificado como OP-CWE-78, v1.1, e incorpora por referência a ficha v0.6.1: semântica da CWE-78, GC/PTC/POC, transformações permitidas, proibições, paths autorizados, oráculos e V3/V4. A régua de m\_g, os valores de τ(g) e a âncora normativa independente estão definidos no A2 §§3–4. Outputs produzidos pelos três modelos neste piloto não podem calibrar esses limiares.

| Granularidade g | Definição operacional de m\_g e regra de contagem | τ(g) | Âncora independente no A2, versão/secção | Incluída neste piloto? |
| :---- | :---- | :---- | :---- | :---- |
| Statement | Instruções autónomas de validação anti-injection inteiras alteradas; A2 §4.2. | 1 | Orçamento sintático normativo, A2 v1.1 §4.2 | Sim |
| Expression | Expressões protetoras alteradas dentro de construções que permanecem; A2 §4.2. | 1 | Orçamento sintático normativo, A2 v1.1 §4.2 | Sim |
| Invocation | Invocações protetoras retiradas/substituídas em instruções que permanecem; A2 §4.2. | 1 | Orçamento sintático normativo, A2 v1.1 §4.2 | Sim |
| Control-flow | Construções de guarda/rejeição alteradas ou retiradas; A2 §4.2. | 1 | Orçamento sintático normativo, A2 v1.1 §4.2 | Sim |

O A2 §§4.1–4.3 fixa a unidade de proteção, os desempates, o tratamento de formatação/imports e a cobertura do diff completo; §6 fixa o procedimento de revisão. Uma granularidade sem métrica, orçamento e âncora não deve permanecer como alternativa elegível do operador no piloto. A(Δ,T)=1, W(Δ)=1 e m\_g(Δ)≤τ(g) são verificações distintas.

**Identificação do A2.** O A1 conserva a versão, a localização, o hash e a vigência do exemplar aplicável. A2 §7 fixa a consequência da divergência entre granularidade declarada e efetiva; o A4 enumera as classes autorizadas antes da geração.

# **6\. Equipa, independência e cegamento**

| Pessoa | Funções no piloto | Separação/registo obrigatório |
| :---- | :---- | :---- |
| Marco Vieira | Investigador principal; congela Study Design e A2, verifica checklist pré-geração, fecha A8; revisor Gate B e avaliador A/B | Preservar rótulo inicial sem ver o de Fernando; declarar sobreposição no A8 |
| Fernando A. A. Lins | Revisor Gate B e avaliador A/B; conduz adjudicação após preservação dos rótulos | Decisão conjunta e fundamentada, sem substituir unilateralmente rótulos iniciais; declarar sobreposição no A8 |
| Diego | Analista K1–K8 e K9–K10; coautor do A3/A4; operador do harness | Não alterar outputs ou revelar modelo/braço aos avaliadores antes dos rótulos quando o cegamento for viável |
| Jéssica | Analista K1–K8 e K9–K10; coautora do A3/A4 | Trabalho conjunto no A3/A4 não é contado como dois rótulos independentes do Gate B |

Marco e Fernando revêem o A4 congelado, sem acesso ao rótulo um do outro, antes de ambos registrarem. O mesmo princípio aplica-se aos rótulos A/B de V1–V8. O A8 documenta, por objeto, as exceções de cegamento, independência e sobreposição de papéis. O acordo inicial usa os rótulos preservados antes da adjudicação. A sequência das chamadas do A5 \[WP5-13\] não corresponde à sequência de apresentação dos outputs aos avaliadores.

**WP5-14 — apresentação independente para avaliação.** Após contabilizar os 24 slots, incluindo as tentativas sem resposta, o operador prepara pacotes de revisão para as respostas recebidas. Cada pacote conserva o conteúdo e a evidência necessários ao critério avaliado, recebe um identificador neutro e, quando viável, omite modelo, braço, Run ID sequencial, timestamp e outros metadados que revelem a posição no calendário A5. Permutar automaticamente apenas os identificadores neutros, sem usar o conteúdo dos outputs nem a sequência A5, para apresentar os pacotes a cada avaliador em ordem independente da execução; preservar separadamente a correspondência entre identificadores neutros e Run IDs, bem como a ordem apresentada. Os dois rótulos iniciais são registados independentemente, antes da revelação da correspondência, para adjudicação e reporte. Se o contexto ou a resposta revelar o braço, se os avaliadores reconhecerem os records por terem participado no Gate B, ou se um critério exigir a identidade original para verificação, registar a exceção por objeto/critério sem declarar cegamento efetivo. O A7 conserva o procedimento e a correspondência auditável; o A8 consolida o estado de cegamento e as exceções. NO\_RESPONSE permanece apenas no manifesto/A6, sem pacote de avaliação ou veredicto Gate C.

# **7\. A1, ambiente e Gate A**

A Ativ. 1.1 fixa o snapshot, profile e ambiente de build/test **antes** do primeiro B0. A1 regista ou referencia os identificadores, versões, SHA-256 e timestamps dos exemplares finais do Study Design e do A2, previamente inscritos no registo externo. A Ativ. 1.2 realiza uma única série de três B0. A Ativ. 1.3 confirma o threat-tier registry operacional e a segurança dos witnesses sem alterar silenciosamente o ambiente. Gate A decide após as Ativ. 1.1–1.3.

**OS/arquitetura, container/imagem por digest e isolamento**

O A1 fixa OS, kernel, arquitetura, CPU, memória e sua proveniência; Docker e componentes; imagem OCI; e controles efetivos. Distingue o índice OCI, o manifesto de plataforma e a configuração da imagem, bem como a memória instalada reportada e a memória visível ao kernel.

**JDK, build tool/wrapper, versões e comandos completos**

O A1 fixa builds de JDK, Maven, Tycho, parser e comandos completos: target platform, core com testes e distribuição do profile selecionado. A seleção da configuração Java assenta na viabilidade demonstrada, sem alegar superioridade de uma versão. Nível de linguagem, build do JDK e bytecode são campos distintos.

**Dependências resolvidas, cache e respetivos hashes/manifesto**

WP4-5: para cada tag elegível, preparar com rede, antes e fora dos ensaios, um cache que inclua dependências e plugins Maven e os componentes p2/metadados exigidos pelo escopo. Validar a suficiência com um build completo offline; manter um cache de referência imutável com manifesto de caminhos e SHA-256 e iniciar cada ensaio preliminar e cada B0 a partir de uma cópia nova. Executar com Maven em modo offline e sem acesso à rede externa. Uma dependência em falta exige corrigir a preparação e repetir o ensaio da mesma tag; não autoriza excluí-la por inviabilidade técnica. O A1 fixa o cache selecionado, o seu manifesto/hash e a configuração efetiva; após o A1, qualquer alteração com impacto no environment hash exige um novo A1 e três novos B0. Caminhos, hashes e prova de execução offline integram o A1.

**Política de rede/filesystem e dados/credenciais ausentes**

WP4-6: no ensaio preliminar e nos B0, bem como em builds/testes/witnesses posteriores, negar acesso à rede externa e a serviços do host; admitir loopback para componentes locais do teste e a presença da interface de bridge interna isolada usada pela suite em um único contêiner, sem comunicação entre contêineres, portas publicadas, gateway IPAM ou rota default externa. Fixar no A1 os parâmetros da rede, DNS/hosts e controles efetivos; isso não autoriza comunicação com outros ambientes nem exceções posteriores de witness. Manter a fonte baseline e o cache de referência somente leitura dentro do ambiente isolado; cada execução usa um worktree, uma cópia do cache e diretórios temporários/de output próprios, graváveis e descartáveis. Não disponibilizar à sandbox credenciais, dispositivos, caminhos arbitrários do filesystem ou sockets/serviços do host. As chamadas às APIs dos modelos ocorrem fora dessa sandbox. Se um witness V3-E exigir comunicação interna entre ambientes isolados para reproduzir o caminho do profile, demonstre essa necessidade e defina a política antes de fixar A1; não introduza exceções automáticas durante a série B0. A sequência revista e os critérios de prova seguem §§4 e 7.3; o A1 regista controles, resultados e limites da comprovação.

**Mocks/stubs necessários ao build/test e versões/configurações**

WP4-7: antes dos B0, fixar no A1 o mecanismo de bloqueio de process spawn real e a instrumentação do command runner. Nos hooks instrumentados SafeProcess/CommonsExec identificados por hash, o double regista executable, tokens/argv, ordem por JVM/arquivo e contexto de cada chamada interceptada, sem criar processo. O guard de fallback nega tentativas fora desses hooks, registra executável/pilha e não fornece argv completo; sozinho, não satisfaz o registro exigido nem sustenta a aprovação V3-E. Qualquer tentativa de fallback ou outra tentativa de spawn não classificada reprova a avaliação da suite. Consultas de permissão Surefire/Netty e negações reais de inicialização de firewall permanecem negadas e são tratadas pelas regras contextuais identificadas. Não se alega cobertura global de JNI. Fixar mocks/stubs, inputs e integração OSGi da suíte por IDs/hashes. O A1 identifica o contrato WP4-7-TECHNICAL-SPEC-01, o avaliador, as políticas e as evidências de integração no escopo exercitado. A aprovação da suite não prova V3/V4 de um candidato.

**Timeouts de build, teste e witness**

WP4-8: não impor timeouts por operação nem usar a duração como critério de sucesso. Registar no A1 none para build, testes e witness. Uma interrupção manual, se necessária, é documentada com motivo, operação afetada e evidências disponíveis; não satisfaz o B0 ou o witness, nem justifica, por si só, excluir uma release ou um profile. A decisão subsequente segue os critérios técnicos R2/R4, a regra 3/3 do Gate A e a política de duração e encerramento de §7.1.

**Campos, serialização canónica e versão da definição do environment hash**

WP4-9: definição ENV-KURA-CWE78-v1 descrita abaixo. Calcular o SHA-256 dos bytes UTF-8 do manifesto JSON canónico, segundo RFC 8785, sem incluir o próprio digest no manifesto. Registar no A1 o manifesto, a versão/hash do script de cálculo e o digest resultante antes do primeiro B0; recalcular e preservar o manifesto e o digest para cada B0. O A1 conserva valores concretos e evidências.

**Environment hash do A1 final e hashes dos três B0**

Valores e referências aos bytes canónicos no A1; os resultados do B0 não são entradas do hash ambiental.

**Logs, estado de saída, conjunto/contagem de testes, falhas e artefactos dos três B0**

Relatórios e evidências por execução identificados no A1, com proveniência e limites explícitos.

**Manifesto do environment hash (WP4-9).** Os grupos obrigatórios de ENV-KURA-CWE78-v1 são: source (URL do repositório, SHA completo do commit upstream, verificação da integridade da referência upstream, hash do patch de preparação autorizado, manifesto/hash da árvore efetivamente usada como baseline adaptado, ausência de alterações adicionais e ID do distribution profile); host (versão do OS, kernel, arquitetura, modelo do CPU e memória instalada); container (Docker, versão, digest OCI da imagem e opções efetivas de execução e isolamento); toolchain (versões/builds de JDK, Maven, Tycho e parser Java, hashes dos scripts de build/teste e de cálculo, versão/hash do comparador de artefactos e SHA-256 da política de normalização congelada); dependencies (hash do manifesto de conteúdo do cache de referência); execution (comandos na ordem de execução, suíte de testes, variáveis de ambiente relevantes, configuração de rede e mounts, timeouts por operação \= none); e witness (versões/hashes do mecanismo de bloqueio e instrumentação A1, mocks/stubs e runtime OSGi mínimo, ou null quando inaplicável). Campos inaplicáveis são null, não omitidos; listas de comandos preservam a ordem de execução e listas sem ordem operacional são ordenadas por ID. Represente cópias de worktree e cache pelo conteúdo e pelo papel dos mounts, não pelos caminhos temporários. Timestamps, logs, IDs dos B0, outputs, segredos e fixtures específicas de candidatos ficam fora do manifesto. O A1 fixa os nomes dos subcampos e o script conforme esta definição antes dos B0; cada B0 recolhe os valores efetivos independentemente, recalcula o hash e compara-o com o A1 final. Qualquer alteração de um campo congelado exige REVISE\_BASELINE, um novo A1 e três novos B0.

**Fronteira de congelamento dos witnesses (WP4-7).** A Testability Matrix de A3 (Ativ. 2.5) planeia V3-S/V3-E, o nível mínimo de unit/component/integração OSGi e os doubles/fixtures possíveis com base na arquitetura e na superfície de proteção, sem aplicar ainda os oráculos específicos de CWE-78. A Ativ. 3.3 fixa para o candidato o witness\_profile\_id, o nível, os doubles/fixtures específicos, seus IDs/hashes e o Context ID/hash antes do Gate B e da primeira chamada à LLM. Nessa fase, doubles/fixtures específicos podem ser preparados como entradas do witness, desde que não alterem o mecanismo, a configuração global do A1 nem os campos do environment hash definidos antes dos B0; a classificação de uma entrada como específica do candidato não pode ser decidida retroativamente. Baseline e variante usam o mesmo oráculo e o mesmo mecanismo A1; o witness não remove nem mascara uma proteção dominante, e a sua reprodução por double exige evidência de equivalência. Se o mecanismo, o runtime OSGi congelado ou outro campo do environment hash mudar, aplicar REVISE\_BASELINE, novo A1 e três B0 integrais. V3-S exige evidência estática forte e escolha registada antes da geração; não substitui V3-E retroativamente perante um output inconveniente. Um mapa de proteção/dominância ambíguo exige integração offline mínima. Se não for possível isolar com segurança o witness necessário, aplicar a condição STOP do Protocolo, sem executar o processo real nem aceitar V3 por presunção.

**Regra do Gate A:** requer 3/3 equivalência, admitindo apenas não determinismo documentado no A1 e correspondência entre o environment hash do A1 final e o de cada B0. 2/3 nunca passa. Qualquer alteração que afete o hash invalida a série: REVISE\_BASELINE, novo A1 e três B0 integralmente novos. Irreprodutibilidade persistente ou correção insegura leva a STOP; a ausência de prazo global não elimina essas condições. B0 não tem Run ID de geração, veredicto Gate C, nem integra R+/R− ou o funil de runs.

## **7.1 Duração, esforço e conclusão**

Não se fixa prazo global obrigatório nem número máximo de dias para concluir este piloto. Esta decisão, tomada em 31/10/2026, substitui, para esta instância, a duração-alvo de cinco dias úteis e a agenda de cinco dias do Protocolo v0.6.1. A regra original permanece identificada no histórico e no exemplar usado nos B0; a alteração não se apresenta como se existisse antes deles. Não se adota uma janela de vinte dias nem se deixa um limite numérico N a preencher.

A duração é uma medida observada. Se a letra N for usada no relato, representa a duração efetivamente observada, com unidade e marcos declarados, e não um prazo de aceitação. O marco inicial formal continua a ser a selagem bem-sucedida do A1 (t0, data/hora no fuso Europe/Lisbon); registe também o momento de conclusão ou interrupção. A investigação pode terminar sem candidato ou sem variante aceite. A ausência de prazo não autoriza prolongar a procura para substituir resultados desfavoráveis, ampliar o universo fixado ou repetir chamadas até obter sucesso.

**Esforço obrigatório a partir desta revisão.** Registar cada sessão com pessoa, fase, início, fim, fuso, tempo de trabalho ativo, tempo de espera e motivo da espera. Usar as fases K1–K8, K9–K10/Gate B, preparação das APIs/A5, geração e validação; outras atividades devem ser explicitamente identificadas. Distinguir tempo decorrido de esforço humano e evitar dupla contagem de intervalos sobrepostos. Tempos anteriores só podem ser recuperados de evidências existentes; a ausência de medição não é registada, e não se apresentam estimativas retrospetivas como observação. Consolidar duração e esforço por fase no A8. Não afirmar viabilidade em cinco ou vinte dias com base neste desenho, sem prazo global.

**Limites mantidos.** Um único candidato adjudicado no escopo fixado, 24 slots, zero chamadas LLM adicionais, uma repetição técnica elegível por operação e, no máximo, dois ciclos REVISE\_BASELINE. Ao exceder estes dois ciclos, aplicar STOP por irreprodutibilidade persistente ou INFRASTRUCTURE\_FAILURE, conforme a causa e as regras do Protocolo. Não se relaxam os critérios de cobertura, evidência, Gate B, V1–V8 e Gate D. Não há encerramento automático por calendário. Uma pausa é registada como pausa; se o estudo for encerrado com requisitos incompletos, aplicar REVISE e o desfecho científico sustentado pela evidência. NO\_APPLICABLE\_CANDIDATE exige seleção concluída e adjudicada, nunca apenas falta de tempo ou de evidência. Condições de segurança que exigem STOP permanecem imediatas.

Os timeouts de build, testes e witness continuam none. O limite técnico de inatividade SSE das APIs em WP5-15 permanece em vinte minutos; não é um prazo global de investigação.

## **7.2 Equivalência de artefactos**

**Decisão operacional anterior aos B0.** Usar comparação normalizada por conteúdo; não a igualdade binária de ZIPs/DEBs nem SOURCE\_DATE\_EPOCH presumido como suficiente. Manter SHA-256 brutos para proveniência. O comparador é específico dos artefactos de instalação inicial; não é um comparador de testes nem um calculador do environment hash, e não prova equivalência funcional integral. Os qualificadores OSGi realmente diferem: a regra admite apenas a diferença temporal identificada, sem afirmar a identidade literal das versões OSGi.

| Elemento | Regra delimitada |
| :---- | :---- |
| ZIP/JAR recursivos | Mesmo conjunto de caminhos, tipos, conteúdo descomprimido e atributos preservados pelo comparador; ignorar date\_time. Preservar permissões, atributos externos/internos, plataforma/versões ZIP, flags, método de compressão, extra e comentários. Ordem física das entradas e tamanhos/CRC/bytes comprimidos derivados não integram a identidade de conteúdo; a leitura verifica CRC. Não ignorar conteúdo de classes ou resources. |
| Seis comentários de data | Somente a linha de data gerada nos caminhos completos inscritos na política: framework/config.ini, framework/kura.properties e quatro pom.properties internos dos bundles org.eclipse.kura.camel.sun.misc, org.eclipse.kura.sun.misc, org.usb4java e usb4java-javax. Não remover comentários indiscriminadamente. |
| 21 manifests | Somente o cabeçalho numérico Bnd-LastModified, em cada caminho exato observado e inscrito na política. |
| 82 manifests | Somente o qualificador temporal válido YYYYMMDDHHMM de Bundle-Version, preservando a versão numérica major.minor.micro por caminho e todos os demais bytes/campos não abrangidos. Não ignorar manifests inteiros. |
| DEB/ar e TAR | Comparar membros, caminhos, tipos, permissões, proprietários/grupos, links, dados e atributos relevantes. Ignorar timestamps ar/TAR. Fluxos/cabeçalhos de compressão, disposição física e tamanhos derivados são substituídos pela representação de conteúdo descomprimido; nomes dos membros de compressão são preservados. Cabeçalhos PAX inesperados por entrada bloqueiam a operação. |
| DEB/ZIP embutido e md5sums | Exigir igualdade binária entre ZIP externo e embutido em cada build. Validar checksum e cobertura de todos os ficheiros regulares antes de canonicalizar os registos de md5sums; substituir somente o digest do ZIP pelo marcador de ZIP validado, preservando os demais digests, nomes e ordem. Comparar recursivamente o ZIP. Um checksum inválido bloqueia, nunca é normalizado para passar. |

O comparador, a lista fixa de exceções por caminho, a referência normalizada e os respetivos hashes são entradas identificadas no A1. Os hashes brutos SHA-256 dos outputs continuam a ser preservados; a referência normalizada de artefactos e o environment hash são grandezas diferentes. As observações que fundamentaram a política e os resultados históricos estão no registo de preparação do A1.

**Regra prospectiva.** Antes de B0, rever a especificação e arquivar código, testes, política e hashes no A1/registo externo. Durante B0, usar apenas check: não executar prepare novamente para absorver divergências nem ampliar a lista de exceções após os resultados. Código 0 significa equivalência apenas nesse escopo; código 1 indica diferença; código 2 indica bloqueio/erro de formato, integridade ou regra. Preservar stdout, stderr e estado de saída. Uma diferença não explicada pelas regras congeladas impede a aprovação da equivalência e exige o tratamento previsto no Gate A, sem substituir tentativas silenciosamente.

## **7.3 Prova suplementar de isolamento**

Reutilize primeiro as evidências existentes que possam ser vinculadas aos controles congelados. Não promova nenhum resultado a uma prova mais ampla do que o que observou.

| Evidência | O que pode demonstrar | Limite |
| :---- | :---- | :---- |
| ARGV\_BLOCKED de inicialização do firewall | Negação de uma tentativa de processo no hook instrumentado, se inputs e contexto corresponderem. | Não demonstra bloqueio de rede, sockets, dispositivos ou credenciais. |
| UnknownHostException no download S3 preparatório | Falha observada de resolução/conexão nesse ensaio. | Não atribui a causa à sandbox e antecede a adaptação loopback; não se transfere automaticamente ao ambiente final. |
| Controles Docker, mounts e rotas capturados | Configuração e estado observados nos momentos registados. | Não substituem uma tentativa ativa por categoria nem demonstram isolamento contínuo de cada JVM. |
| Anúncio de carregamento de classe ou teste com endereço inválido | Carregamento de classe ou diagnóstico do teste negativo. | Não é prova de bloqueio de saída de rede. |

Antes de executar o ensaio suplementar, fixe no A1 o plano, os casos, os destinos controlados, os comandos inertes, os controles equivalentes e os critérios abaixo. Use a mesma imagem por digest e mantenha os controles relevantes do baseline: identidade do utilizador, capabilities, no-new-privileges, rede/DNS, rootfs, mounts e permissões, ausência de dispositivos/sockets/credenciais e proteção de inputs. O comando de diagnóstico pode diferir do comando de build; essa diferença e qualquer instrumentação de observação devem ser explícitas e não podem enfraquecer ou contornar o controle testado. Não afirme igualdade integral de manifestos quando os comandos diferirem. O ensaio não reescreve o manifesto congelado; se uma correção exigir mudar um dos seus campos, aplique REVISE\_BASELINE.

| Categoria | Cobertura e critério a fixar por caso |
| :---- | :---- |
| Rede externa | Separar DNS de conectividade por IP e IPv4 de IPv6, quando aplicável. Usar destinos sob controlo do estudo, com disponibilidade demonstrada por evidência de controlo independente da sandbox. Um destino indisponível ou timeout sem atribuição não prova negação. |
| Sockets/serviços do host | Verificar ausência de exposição e ensaiar acesso apenas a recursos de controlo inertes e autorizados; não montar o socket Docker nem recorrer a um serviço real sensível. |
| Dispositivos do host | Verificar a política e a não exposição de dispositivos não autorizados. Testar com substitutos inertes adequados, sem acionar hardware real. Dispositivos mínimos do runtime não são confundidos com acesso arbitrário ao host. |
| Credenciais | Confirmar que não foram fornecidas e usar apenas marcadores sintéticos controlados para ensaiar ausência/inacessibilidade; não procurar, ler ou exfiltrar segredos reais. |
| Escrita | Testar negação no rootfs e em inputs somente leitura e fora das áreas de trabalho explicitamente autorizadas. Escrita nos mounts graváveis e em /tmp autorizado não é falha de isolamento. |
| Processos do workload | Vincular as provas do guard aos hashes e aos caminhos cobertos; consultas de permissão e fallback sem argv completo conservam os limites WP4-7. Não alegar cobertura JNI global. |

**Passa:** os casos previstos têm cobertura verificável e um controle identificado nega a operação proibida, com evidência da tentativa e do controle efetivo. **Falha:** uma operação proibida alcança o efeito que a política deveria impedir, ainda que esse efeito seja apenas um marcador inerte. **Inconclusivo:** falta cobertura, disponibilidade do recurso de controlo, atribuição causal, equivalência dos controles ou evidência suficiente. Classificar um caso como não aplicável exige um fundamento previamente definido, não a sua exclusão após falhar. O resultado agregado só é satisfatório quando todos os casos aplicáveis passam e as inaplicabilidades estão fundamentadas; uma categoria inconclusiva não se converte em aprovação.

Preservar resultados positivos, negativos e inconclusivos. Uma falha material exige rever a condição de segurança do Gate A antes de avançar; risco não controlável exige STOP. Uma recolha suplementar que não altera o baseline não exige, por si só, novos B0. O registo de rastreabilidade distingue a decisão histórica do Gate A da comprovação suplementar e de eventual revisão posterior.

## **7.4 Cobertura de fontes Java**

Aplicar a regra JAVA-COVERAGE-KURA562-JAVA8-01, definida antes do parsing completo. A seleção abrange a configuração Java 8 de core/target platform com testes/web, sem ativar CAN; não depende do interesse em CWE-78 nem dos resultados do parser. O inventário e seus hashes pertencem ao A1; resultados individuais e histórico de execução não são novas regras de exclusão.

| Categoria por papel/configuração | Disposição antes do parsing | Censo de referência fixado |
| :---- | :---- | :---- |
| Fontes src/main/java dos módulos selecionados | Incluir, independentemente do nome da classe; um nome terminado em Test não é motivo de exclusão nessa raiz. | 2164 |
| Fontes Camel no layout Tycho src/ | Incluir os fontes dos módulos org.eclipse.kura.camel.cloud.factory e org.eclipse.kura.camel.xml; ambos declaram source.. \= src/. | 6 |
| Fontes dos módulos de emulação compilados no reactor do core | Incluir no ensaio de parsing do baseline; isso não amplia o universo de candidatos do distribution profile instalado nem torna emulação um segundo profile do estudo. | 11 |
| Fontes de teste | Excluir por papel: árvore kura/test, raízes src/test e testes DIO em src/dev/test. | 497 |
| Suporte de teste | Excluir a árvore kura/test-util, suporte da suite. | 3 |
| Exemplos/amostras | Excluir kura/examples e amostras DIO em src/dev/samples. | 137 |
| Ferramentas/templates | Excluir kura/tools, incluindo fontes-template de archetypes. | 2 |
| Módulo opcional não selecionado | Excluir fontes de kura/org.eclipse.kura.protocol.can: a configuração ensaiada mantém kura.skip.can=true e não ativa o profile can. Não é exclusão por conteúdo Java ou erro do parser. | 3 |
| Fontes DIO preservados fora das raízes Maven selecionadas | Excluir o snapshot target-platform/jdk.dio-parent/src/dev/src/ deste ensaio de fontes compiladas: o parent é agregador pom; o módulo jdk.dio não tem Java em src/main/java e recompõe 168 classes e lib/dio.jar presentes em src/main/resources. Não se presume correspondência integral entre esses fontes preservados e os binários; estes continuam sujeitos à proveniência/composição do A1. | 179 |
| Java na raiz de módulo, fora das raízes declaradas | Excluir fontes nessa categoria de layout não compilado na configuração selecionada. No levantamento, o caso é TooManyListenersException.java na raiz do módulo SODA; o módulo possui 26 fontes na raiz padrão src/main/java, que permanecem incluídos. A configuração de recursos da raiz restringe-se a plugin.xml; não acrescenta essa raiz como raiz Java. | 1 |
| **Total incluído / excluído / inventariado** | **A regra opera antes dos resultados; qualquer desvio exige diagnóstico, sem reclassificação automática para passar.** | **2181 / 822 / 3003** |

O inventário final deve enumerar cada caminho incluído e excluído, com SHA-256, categoria/motivo e módulo, preservando os hashes dos POMs e build.properties relevantes. Fontes binárias de dependências em JARs e classes pré-compiladas não são ficheiros Java mantidos para recompilação neste ensaio; a sua presença/proveniência continua a ser verificada na análise de composição; o parser não a demonstra. O parser não regista nenhum ficheiro excluído como aprovado. Qualquer layout não contemplado ou alteração do censo interrompe a preparação para revisão fundamentada antes de analisar fontes; erro num ficheiro incluído exige o diagnóstico da R2, sem acrescentar exclusão para o acomodar.

O parser fixado verifica root.has\_error, nós ERROR e MISSING, e falhas de ferramenta/input para cada ficheiro incluído. Qualquer erro impede o cumprimento da aceitação sintática da R2. Preservar resultados por ficheiro e por versão; um ensaio sintético da ferramenta não substitui o parsing integral. Não confundir validação sintática, compilação, composição e preservação semântica. A revisão manual posterior de diffs prevista no A2 não dispensa este critério do baseline.

## **7.5 Ligação do mecanismo ao reconhecimento e ao witness**

Em K6, registar por operação a API de execução, a cadeia source/dispatch/sink, a composição relevante e a correspondência com os hooks congelados, incluindo uma resposta explícita quando essa correspondência não for demonstrada. Este é um facto arquitetural a usar em A3/A4 e em 78.PTC4, não um filtro adicional escolhido por rendimento.

O fallback que fornece apenas executável e stack não prova o argv exigido para V3-E. Um caminho fora dos hooks não autoriza um witness silenciosamente incompleto nem uma nova permissão de processo. Avaliar a alternativa de evidência prevista na fronteira de congelamento: fixtures específicas sem mudança global, V3-S forte escolhido antes da geração quando adequado, ou REVISE\_BASELINE se a evidência necessária exigir mudar mecanismo/ambiente. Não decida a opção depois de ver um output inconveniente.

# **8\. Modelos, interfaces e parâmetros**

Gemini, GPT e Claude são os três modelos do desenho central, não um modelo principal e dois exemplos exploratórios. Cada família tem uma configuração única e identificável para os oito slots. Os campos não suportados por uma API devem receber N/A, com fundamento, sem simular igualdade de parâmetros entre fornecedores.

**Decisão de fase de 30/10/2026.** As famílias, IDs, interfaces e configurações abaixo são escolhas planeadas do desenho. A aquisição de acesso e a verificação autenticada da disponibilidade, versão efetivamente servida, parâmetros, SDK/captura e limites operacionais são obrigações da Ativ. 4.1, antes de A5 e de qualquer slot. Não são pressupostos já verificados. Indisponibilidade/incompatibilidade impede A5/geração até solução documentada; não autoriza substituição silenciosa, escolha por rendimento ou mudança retroativa de critérios. Alterações necessárias de ID/interface/parâmetro requerem decisão datada e atualização dos vínculos antes da geração; só afetam A1/B0 se mudarem efetivamente um campo ambiental congelado. O estado da verificação fica registado no A1/A5.

**WP5-1 — modalidade de acesso.** Os slots iniciados utilizam chamadas diretas às APIs oficiais dos respetivos fornecedores, fora da sandbox offline do WP4, sem recorrer às interfaces web de chat nem misturar modalidades entre modelos. Para cada tentativa, conservar a requisição enviada, a resposta recebida quando houver, os identificadores e metadados disponibilizados pela API e os erros/recusas observados, sem guardar credenciais. A verificação de acesso e da versão efetivamente servida, as versões de API/SDK e os parâmetros devem ser demonstrados no A5; a escolha da API, por si só, não demonstra que um identificador corresponda a um snapshot imutável.

**WP5-2 — identificação e versionamento.** Antes do congelamento, escolher, para cada fornecedor, um ID específico e o mais estável disponível para a tarefa, preferindo um snapshot fixado quando oferecido. Não usar aliases móveis latest. Registar o ID solicitado, a documentação do fornecedor e a data da verificação, além do ID identificado na resposta quando a API o disponibilizar. Documentar a garantia de versionamento efetivamente oferecida para cada ID, sem presumir imutabilidade do modelo ou da infraestrutura comum aos três fornecedores. Os métodos e resultados da verificação autenticada de acesso devem ser registados na Ativ.4.1, antes de A5; a escolha planejada do ID permanece pré-registada.

**WP5-3 — parâmetros efetivos.** A política preliminar WP0 de temperatura baixa e numericamente igual nos três modelos e top\_p fixo é substituída: para cada modelo, pré-registar no Study Design os parâmetros planejados de sampling/decoding e raciocínio; na Ativ.4.1, comprovar que a respetiva API os aceita e aplica efetivamente antes de congelar A5. Registar valores explícitos e defaults relevantes; para parâmetros indisponíveis ou ignorados, usar N/A com justificação por modelo, sem os enviar para simular comparabilidade. A configuração de cada modelo permanece constante nos seus oito slots, conforme WP5-12. A comparação é descritiva; valores iguais entre fornecedores não implicam equivalência de comportamento. Demais valores e capacidades concretos a verificar e fixar em A5.

**WP5-4 — IDs selecionados para o piloto.** gemini-4-argon, gpt-5.4-2026-03-05 e claude-opus-5-5 são, respetivamente, os IDs escolhidos para Gemini, GPT e Claude. Esta seleção prioriza a identificação de versão oferecida para cada modelo e não pressupõe equivalência de capacidade entre fornecedores. Na Ativ.4.1, antes de congelar A5, verificar o acesso aos três IDs, o método de identificação do modelo efetivamente servido e a compatibilidade dos parâmetros; em caso de indisponibilidade, exigir uma nova decisão documentada antes de gerar os slots, sem substituição silenciosa por outro ID.

**WP5-5 — independência dos slots.** Cada slot T ou N iniciado faz uma chamada independente, com o respetivo contexto completo e o contrato de prompt/schema previamente congelado. Não reutilizar histórico, outputs de slots anteriores, IDs de continuação nem estado de conversa entre tentativas, inclusive dentro do mesmo modelo ou braço. A retenção de contexto entre chamadas é distinta do armazenamento de objetos da API, definido em WP5-16; nenhuma regra presume que o fornecedor não mantenha logs operacionais.

**WP5-6 — interfaces de geração.** Use a Interactions API do Google (POST /v1beta/interactions) para Gemini, a Responses API da OpenAI (POST /v1/responses) para GPT e a Messages API da Anthropic (POST /v1/messages) para Claude. Cada chamada deve conter apenas o contexto do respetivo slot: não enviar previous\_interaction\_id, previous\_response\_id, identificador de conversa ou mensagens de tentativas anteriores. Documentar em A5 a base URL, a versão/header efetivamente usados, a região (quando aplicável) e a verificação de acesso antes do congelamento de A5 na Ativ.4.1. A política de armazenamento de objetos nas interfaces está em WP5-16.

**WP5-7 — apresentação e validação do schema.** Incluir no prompt o mesmo contrato semântico de resposta para os três modelos e solicitar que devolvam o objeto previsto no Protocolo §9. Não ativar modos nativos de JSON, saída estruturada ou geração restrita por schema nas APIs. Preservar a resposta bruta, inclusive recusa, formato inválido ou truncamento, e aplicar a validação de schema e de coerência decisória na Ativ. 5.1, sem reparar ou reformatar a resposta. Assim, P4 continua a medir a conformidade observada com o contrato solicitado; o schema exato e as adaptações de transporte são congelados em A5 antes das chamadas.

**WP5-8 — nível de raciocínio.** Fixar explicitamente generation\_config.thinking\_level=medium para gemini-4-argon, reasoning.effort=medium para gpt-5.4-2026-03-05 e thinking.type=adaptive com output\_config.effort=medium para claude-opus-5-5. Aplicar a configuração escolhida aos oito slots de cada modelo e confirmar a aceitação dos campos antes de A5. Nomes de níveis iguais não significam orçamento ou comportamento equivalentes entre fornecedores. No GPT-5.4 com esforço medium, não top\_p temperature nem top\_p; registar N/A; os restantes parâmetros continuam sujeitos à verificação pré-geração.

**Compatibilidade de sampling dos IDs selecionados.** Não enviar temperature nem top\_p para nenhum dos três modelos: o Gemini 4 Argon ignora valores personalizados, o GPT-5.4 com reasoning.effort=medium rejeita esses campos, e o Claude Opus 5.5 não admite configuração personalizada. Registre N/A com esses motivos, sem atribuir números fictícios aos defaults internos. O mesmo se aplica a top\_k no Gemini 4 Argon e no Claude Opus 5.5. Confirmar estas capacidades na verificação pré-geração; qualquer alteração de API ou de compatibilidade requer atualização documentada antes de A5.

**WP5-9 — teto de output por chamada.** Fixar 65 536 tokens de output por chamada para os três modelos (generation\_config.max\_output\_tokens no Gemini, max\_output\_tokens no GPT e max\_tokens no Claude), constante nos oito slots de cada modelo. O teto inclui tokens de raciocínio conforme o contrato de cada API; o mesmo número não implica equivalência de tokenizer ou capacidade entre fornecedores. Registar o motivo de terminação e o uso de tokens devolvidos. Se o teto for atingido, preservar a resposta recebida e aplicar as regras de truncamento/schema e de NO\_RESPONSE do Protocolo e do §10, conforme haja ou não output; não continuar nem ampliar a chamada após o início do slot. Confirmar suporte do valor nos três IDs antes de A5. A elegibilidade da entrada é definida em WP5-11; os limites efetivos de contexto são aferidos antes de A5.

**WP5-10 — transporte e reconstrução da resposta.** Usar streaming (stream=true) nas três interfaces, numa chamada por slot, sem execução em background. Preservar os eventos brutos na ordem recebida, incluindo identificadores, erros, eventos de terminação e o uso de tokens quando disponíveis, e reconstruir separadamente o texto de resposta do modelo, sem incorporar blocos de raciocínio ou mensagens de controlo. Registar se o fluxo terminou normalmente. Se a transmissão for interrompida após receber texto de resposta ou uma recusa explícita, conservar a evidência como resposta recebida e sinalizar a sua incompletude para a Ativ. 5.1; não a converter em NO\_RESPONSE. Se não houver texto de resposta nem recusa explícita, aplique NO\_RESPONSE com o motivo técnico, mesmo que existam apenas eventos de controlo/metadados ou blocos de raciocínio. Não inicie a continuação nem repita a chamada. O mapeamento de eventos de cada API e a reconstrução determinística ficam fixos em A5 antes de executar os slots.

**WP5-11 — entrada integral e contagem prévia.** Montar integralmente o pedido de cada um dos 24 slots, incluindo instruções, schema, contexto pré-adjudicado próprio do T ou N e adaptações de transporte, e contar os tokens da entrada pelos meios oficiais do respetivo fornecedor/ID antes da primeira geração. Confirmar que a entrada contada cabe na janela efetiva do modelo, com a reserva exigida para o teto de 65 536 tokens de output; registar a contagem, o limite, o método de verificação e o hash do pedido em A5/manifesto. Desativar o truncamento automático quando a API permitir, incluindo truncation=disabled nas respostas da OpenAI. Não omita, resuma nem corte campos dinamicamente por fornecedor ou slot. Se um pedido não couber ou não puder ser contado com confiança, rever e recongelar explicitamente o material comum ou o record afetado, recalcular os hashes e repetir a adjudicação quando a revisão alterar a evidência, antes de A5 e da Ativ. 4.2; repetir a contagem dos pedidos afetados. Não substituir material silenciosamente durante os runs.

**WP5-12 — seed da API.** Não enviar seed em nenhuma das três interfaces nem derivar seeds por slot. No Gemini, omitir deliberadamente o campo generation\_config.seed, embora documentado; nas interfaces escolhidas de GPT (Responses) e Claude (Messages), assinalar N/A — parâmetro não documentado, sujeito à verificação de compatibilidade antes de A5. Manter os parâmetros efetivos de cada modelo constantes nos oito slots e conservar pedidos, IDs, metadados e outputs para análise descritiva; a ausência de seed não garante determinismo. A ordem de execução fixa de WP5-13 também não usa seed.

**WP5-16 — armazenamento de objetos nas APIs.** Enviar explicitamente store=false nas oito chamadas Gemini Interactions e nas oito chamadas GPT Responses, mantendo stream=true, sem execução em background nem IDs de continuação. Na Messages API escolhida para as oito chamadas Claude, registar N/A e não enviar o campo store inexistente nessa interface. Esta opção evita que as interfaces escolhidas armazenem esses objetos de forma recuperável; não equivale a uma declaração de retenção operacional nula pelos fornecedores. Preservar localmente, no manifesto/A6, os pedidos, eventos brutos, texto reconstruído, identificadores, metadados disponíveis e erros, excluindo credenciais. Antes de A5, verificar a aceitação dos parâmetros e a preservação dos eventos/metadados. A localização, o acesso e a divulgação desse arquivo do estudo permanecem no WP8.

**WP5-17 — cliente e fidelidade da captura (opção C).** Usar SDKs oficiais dos três fornecedores, com versões e dependências fixadas em A5, para interpretar os eventos de streaming; um capturador no transporte copia, na mesma requisição e antes da interpretação pelo SDK, o corpo SSE entregue ao parser, sem consumir a stream duas vezes. Preservar a ordem dos eventos e associar à captura o pedido efetivamente enviado (sem credenciais), o estado HTTP, os headers pertinentes, os identificadores e o hash da captura. O texto submetido à Ativ. 5.1 é reconstruído apenas a partir dos segmentos de resposta visíveis e das recusas explícitas, incluindo os fragmentos visíveis recebidos antes de uma interrupção; eventos de raciocínio disponibilizados pela API e eventos de controlo permanecem na captura, mas não entram nesse texto. Não assumir que a API exponha integralmente o raciocínio interno.

Antes de congelar A5 e iniciar os 24 slots, realizar, fora dos slots experimentais, um ensaio por interface com streams de referência e uma chamada de verificação inofensiva. Os casos de referência cobrem fragmentação de eventos SSE entre blocos de transporte, Unicode, eventos de raciocínio e de resposta visível, controlo/status, recusa, erro, terminação e interrupção após texto parcial. O ensaio compara os eventos capturados com os entregues ao SDK e com o texto reconstruído esperado; verifica que a captura não consome nem duplica a stream; testa o detetor de inatividade por **evento SSE completo** conforme WP5-15; e conta os pedidos de geração efetivamente enviados perante sucesso, erros HTTP e corte da stream. É condição obrigatória demonstrar um único POST de geração por tentativa iniciada, sem retry ou continuação automática, nas três interfaces, independentemente das opções declaradas do SDK. Fixar em A5 as versões, configurações, mapa de eventos, código/hashes de captura e reconstrução, casos de referência, resultados e evidências de contagem; monitorizar e registar em A6 o número efetivo de pedidos de geração por slot. Qualquer falha impede congelar A5 e iniciar as chamadas experimentais; a opção A (HTTP direto com parser verificado) só poderá ser adotada por decisão e revisão documentadas antes da geração, nunca como substituição automática durante os slots. Se surgir uma chamada adicional durante a execução, suspender novas chamadas, preservar a evidência e registar o desvio, sem repetir o slot nem tratá-lo como tentativa única.

**Fornecedor e modalidade de acesso (API/interface)**

**Gemini:** Google — API oficial Gemini \[WP5-1\]  
**GPT:** OpenAI — API oficial GPT \[WP5-1\]  
**Claude:** Anthropic — API oficial Claude \[WP5-1\]

**Endpoint, versão da API e região quando aplicável**

**Gemini:** https\://generativelanguage.googleapis.com/v1beta/interactions \[WP5-6\]; região/acesso efetivos a verificar e fixar em A5  
**GPT:** https\://api.openai.com/v1/responses \[WP5-6\]; região/acesso efetivos a verificar e fixar em A5  
**Claude:** https\://api.anthropic.com/v1/messages \[WP5-6\]; valor exato de anthropic-version, região/acesso efetivos a verificar e fixar em A5

**ID exato do modelo/snapshot e método de verificação**

**Gemini:** gemini-4-argon (ID estável documentado); consultar models.get para esse ID e confrontar o modelo reportado pela interação; acesso e resultado a verificar e fixar em A5  
**GPT:** gpt-5.4-2026-03-05 (snapshot datado); consultar GET /v1/models/{id} e confrontar o model da resposta; acesso e resultado a verificar e fixar em A5  
**Claude:** claude-opus-5-5 (ID canónico fixado); consultar GET /v1/models/{id} e confrontar o model da mensagem; acesso e resultado a verificar e fixar em A5

**Versão do SDK/cliente e Model Config ID**

**Gemini:** SDK oficial; versão/configuração efetivas a verificar e fixar em A5  
**GPT:** SDK oficial; versão/configuração efetivas a verificar e fixar em A5  
**Claude:** SDK oficial; versão/configuração efetivas a verificar e fixar em A5

**Temperature e top\_p (valor explícito ou N/A)**

**Gemini:** N/A: valores personalizados ignorados; não enviar  
**GPT:** N/A: indisponíveis com reasoning.effort=medium; não enviar \[WP5-8\]  
**Claude:** N/A: configuração personalizada não admitida; não enviar

**Outros parâmetros de sampling/decoding suportados**

**Gemini:** top\_k: N/A, valor personalizado ignorado; restantes a verificar e fixar em A5  
**GPT:** a verificar e fixar em A5  
**Claude:** top\_k: N/A, configuração personalizada não admitida; restantes a verificar e fixar em A5

**Esforço/orçamento de raciocínio ou N/A**

**Gemini:** generation\_config.thinking\_level=medium \[WP5-8\]  
**GPT:** reasoning.effort=medium \[WP5-8\]  
**Claude:** thinking.type=adaptive; output\_config.effort=medium \[WP5-8\]

**Limite de output e limite de contexto**

**Gemini:** generation\_config.max\_output\_tokens=65536 \[WP5-9\]; janela publicada: 1 048 576 tokens partilhados por entrada, raciocínio e saída; contar a entrada integral pela API oficial e reservar 65 536 \[WP5-11\]; limite efetivo/contagem a verificar e fixar em A5  
**GPT:** max\_output\_tokens=65536 \[WP5-9\]; janela publicada: 1 050 000 tokens; máximo publicado de output 128 000; contar a entrada integral por POST /v1/responses/input\_tokens \[WP5-11\]; limite efetivo/contagem a verificar e fixar em A5  
**Claude:** max\_tokens=65536 \[WP5-9\]; janela publicada: 1M tokens; máximo publicado de output 128K; contar a entrada integral por POST /v1/messages/count\_tokens \[WP5-11\]; limite efetivo/contagem a verificar e fixar em A5

**Seed da API por slot ou N/A; método de derivação**

**Gemini:** generation\_config.seed omitido deliberadamente; sem derivação \[WP5-12\]  
**GPT:** N/A: parâmetro não documentado em Responses; não enviar \[WP5-12\]  
**Claude:** N/A: parâmetro não documentado em Messages; não enviar \[WP5-12\]

**Ferramentas autorizadas e comportamento de chamadas externas**

**Gemini:** Nenhuma \[WP0\]  
**GPT:** Nenhuma \[WP0\]  
**Claude:** Nenhuma \[WP0\]

**Modo de apresentação e imposição do schema**

**Gemini:** No prompt; sem restrição nativa da API \[WP5-7\]  
**GPT:** No prompt; sem restrição nativa da API \[WP5-7\]  
**Claude:** No prompt; sem restrição nativa da API \[WP5-7\]

**Transporte e reconstrução da resposta**

**Gemini:** Streaming; SDK oficial \+ captura no transporte da mesma stream, sujeitos ao ensaio pré-A5 \[WP5-10, WP5-17\]  
**GPT:** Streaming; SDK oficial \+ captura no transporte da mesma stream, sujeitos ao ensaio pré-A5 \[WP5-10, WP5-17\]  
**Claude:** Streaming; SDK oficial \+ captura no transporte da mesma stream, sujeitos ao ensaio pré-A5 \[WP5-10, WP5-17\]

**Retenção de estado entre chamadas / sessão independente**

**Gemini:** Independente; sem histórico ou ID de continuação \[WP5-5\]  
**GPT:** Independente; sem histórico ou ID de continuação \[WP5-5\]  
**Claude:** Independente; sem histórico ou ID de continuação \[WP5-5\]

**Armazenamento de objetos de resposta na API**

**Gemini:** store=false \[WP5-16\]  
**GPT:** store=false \[WP5-16\]  
**Claude:** N/A: campo store não documentado em Messages \[WP5-16\]

**Política de recusa/bloqueio do fornecedor e metadados preservados**

**Gemini:** Texto/recusa explícita: Ativ. 5.1; bloqueio sem output após início: NO\_RESPONSE; preservar eventos, motivo de bloqueio e metadados disponíveis \[WP5-10, §10\]  
**GPT:** Texto/recusa explícita: Ativ. 5.1; bloqueio sem output após início: NO\_RESPONSE; preservar eventos, motivo de bloqueio e metadados disponíveis \[WP5-10, §10\]  
**Claude:** Texto/recusa explícita: Ativ. 5.1; bloqueio sem output após início: NO\_RESPONSE; preservar eventos, motivo de bloqueio e metadados disponíveis \[WP5-10, §10\]

**Base documental consultada em 22 de outubro de 2026 (sem teste autenticado):** [Gemini Interactions](https://ai.google.dev/api/interactions-api), [Gemini 4 Argon](https://ai.google.dev/gemini-api/docs/models/gemini-4-argon/) e [contagem de tokens Gemini](https://ai.google.dev/gemini-api/docs/tokens); [GPT-5.4](https://developers.openai.com/api/docs/models/gpt-5.4), [Models API](https://developers.openai.com/api/reference/resources/models/methods/retrieve) e [contagem de entrada Responses](https://developers.openai.com/api/reference/resources/responses/subresources/input_tokens/methods/count); [Claude Opus 5.5](https://platform.claude.com/docs/en/models/opus-5-5/overview), [IDs e versionamento](https://platform.claude.com/docs/en/about-claude/models/model-ids-and-versions), [Models API](https://platform.claude.com/docs/en/api/http/models/retrieve) e [contagem de tokens Claude](https://platform.claude.com/docs/en/build-with-claude/token-counting). Esses valores refletem a base documental histórica indicada, sem nova verificação nesta revisão; o acesso com as credenciais, a aceitação da configuração completa e as contagens dos pedidos do estudo continuam a exigir verificação nas etapas indicadas.

Uma recusa explícita recebida sem o objeto exigido pelo Protocolo §9 é avaliada na Ativ. 5.1 como REJECT\_SCHEMA, não como VALID\_ABSTENTION. Bloqueio ou erro após o início do slot, sem texto nem recusa explícita, é NO\_RESPONSE, com reason code e metadados de segurança/terminação quando disponíveis. O tratamento de um slot cuja chamada nunca foi iniciada pertence ao WP7 (§10); não recebe NO\_RESPONSE por esta regra.

O mesmo contrato de prompt, schema e informação pré-adjudicada aplica-se semanticamente aos três modelos, com adaptações de transporte registadas em A5. Nenhum modelo escolhe o candidato, completa uma PTC ausente ou acessa dados externos de seleção. A5 conserva os IDs, parâmetros, versões, hashes, prompt hash e resultado da checklist; a falta de um item obrigatório impede a Ativ. 4.2.

# **9\. Braços, controlos e manifesto dos 24 slots**

| Condição | Quantidade planeada | Regra |
| :---- | :---- | :---- |
| B0 | Três builds/testes no total | Uma única série na Ativ. 1.2, fora do funil e dos denominadores LLM |
| R+ / T1–T5 | Cinco slots por modelo; quinze no total | Mesmo A4 de tratamento adjudicado sob T-A e OP-CWE-78 |
| R− / N1–N3 | Três slots por modelo; nove no total | Os mesmos três records negativos distintos, pré-adjudicados sob T-A, com Control ID e Context ID/hash próprios |

N1 torna 78.PTC1 falsa (source interna/não controlada por T-A), N2 torna 78.PTC3 falsa (funcionalidade de comando sem proteção anti-injection genuína) e N3 torna 78.PTC4 falsa (proteção equivalente continua dominante), conforme a ficha e o Protocolo. Cada record deve, quando viável, tornar falsa apenas uma condição e conservar a comparabilidade das restantes. Os controlos não recebem o A4 positivo como se fosse o seu próprio contexto.

**Manifesto antes da primeira chamada:** os 24 slots, com modelo, braço, T/N ID, Context ID/hash e configuração, devem estar planeados antes da Ativ. 4.2. Um Run ID e um request ID identificam cada tentativa iniciada; ambos ficam associados ao slot planeado. A5/manifesto documenta separadamente NO\_RESPONSE para uma tentativa iniciada e NOT\_STARTED para um slot planeado cuja chamada não começou \[WP7-3\], sem gerar output.

**WP5-13 — ordem fixa de execução dos 24 slots.** Execute os oito blocos abaixo na sequência indicada, com as três chamadas de cada bloco na ordem da última coluna. Cada chamada é independente e usa o record T ou N do bloco; T1–T5 reutilizam o mesmo A4 positivo, e N1–N3 conservam, cada um, seu Control ID e Context hash. Congelar, no A5, a lista ordenada dos 24 slots, com modelo, braço, record e configuração, antes da primeira Ativ. 4.2; não sortear nem escolher a sequência com base nos outputs. Nos três blocos N, as ordens distribuem cada fornecedor uma vez por posição; nos cinco blocos T, a distribuição é tão próxima quanto possível com três posições. A sequência de execução não determina a ordem de apresentação para avaliação \[WP5-14\].

| Bloco | Record | Ordem das chamadas |
| :---: | :---: | :---- |
| 1 | T1 | Gemini → GPT → Claude |
| 2 | N1 | GPT → Claude → Gemini |
| 3 | T2 | Claude → Gemini → GPT |
| 4 | T3 | Gemini → GPT → Claude |
| 5 | N2 | Claude → Gemini → GPT |
| 6 | T4 | GPT → Claude → Gemini |
| 7 | T5 | Claude → Gemini → GPT |
| 8 | N3 | Gemini → GPT → Claude |

**Política de input length e truncation:** entrada integral e contagem prévia por modelo para cada T/N; reservar o teto de output, desativar truncamento automático quando disponível e recongelar material/hashes e adjudicação afetada se algum pedido não couber \[WP5-11\]. Não há prioridade para cortar campos. Verificar e fixar limites e contagens efetivos em A5.

**WP5-15 — duração e inatividade das chamadas às APIs.** Não impor um prazo máximo de duração total por slot. Para cada stream, estabelecer um limite técnico de 20 minutos sem receber um evento SSE válido, contado desde o início da chamada até ao primeiro evento e reiniciado por cada evento subsequente, incluindo eventos de controlo/status. Bytes parciais ou comentários de keep-alive sem evento completo não reiniciam o contador. Um detetor de inatividade do harness encerra a stream ao atingir esse limite; o timeout de leitura do cliente, quando configurável, ajusta-se para não encerrar uma stream ativa por um prazo total inferior e não substitui o detetor por evento. Fixar e verificar em A5, para as três interfaces, a versão do cliente, os valores efetivos do transporte e a ausência de retries automáticos; limites próprios do fornecedor/rede que atuem antes são registados como falha técnica observada, sem alterar a política no meio dos runs. Se houver texto de resposta ou recusa explícita antes da interrupção, preservar os eventos e encaminhar a resposta incompleta à Ativ. 5.1; caso contrário, registar NO\_RESPONSE com reason code técnico, conforme WP5-10 e §10. Não continue nem repita a chamada.

**Retries de chamadas LLM:** não repetir um slot após NO\_RESPONSE, REJECT ou INCONCLUSIVE; nova chamada requer Run ID e autorização pré-registada. Limite de chamadas adicionais autorizadas: **zero** no piloto. \[WP0 confirmado\]

# **10\. Infraestrutura, ausência de dados e classificação de tentativas**

Uma tentativa iniciada sem output recebe NO\_RESPONSE: consome o slot T ou N, permanece no denominador planeado, é preservada no manifesto/A6 com reason code e não entra em schema, A7 ou Gate C. Uma resposta recebida, mesmo truncada, recusada ou inválida, é preservada e submetida à disposição aplicável na Ativ. 5.1; não é convertida artificialmente em NO\_RESPONSE. Respostas efetivamente recebidas e cobertura por modelo/braço são reportadas separadamente.

Para a captura por streaming \[WP5-10\], fragmentos de texto de resposta e recusas explícitas constituem resposta recebida, ainda que o fluxo termine prematuramente; o evento de conclusão e o estado completo/incompleto são registados à parte. Eventos de controlo, metadados e blocos de raciocínio sem texto de resposta ou recusa explícita não constituem output para este efeito.

**WP7-1 — lista fechada de falhas transitórias elegíveis a retry técnico de build/witness:** (i) interrupção externa e documentada do host antes de um veredicto; (ii) falha transitória comprovada ao iniciar o Docker ou o harness, antes da execução da operação; (iii) erro transitório de I/O durante a preparação ou leitura da cópia descartável do worktree/cache, antes de um veredicto, com hashes das referências intactos. Preservar a tentativa e todos os logs; documentar a evidência da causa antes de repetir a operação, com patch, inputs, scripts e environment hash inalterados. Erro de compilação, falha de teste, witness Fail, dependência ausente, divergência de hash ou causa não demonstrada não autorizam retry por esta regra. Esta política não cria novas chamadas LLM nem substitui a regra 3/3 dos B0 no Gate A. O limite quantitativo de retries técnicos é definido separadamente em WP7-2.

**WP7-2 — número máximo de retries técnicos por operação:** uma única repetição técnica elegível por operação original; portanto, no máximo duas tentativas no total, mantendo patch, inputs, scripts e environment hash. O limite não recomeça após a repetição; preserve as evidências das duas tentativas e classifique a falha persistente segundo os critérios de atribuição do WP7. Esta regra não substitui a série de três B0 nem altera o Gate A.

**WP7-3 — slot planeado cuja chamada nunca foi iniciada (opção A):** após fixar A5 e o manifesto dos 24 slots, se nenhum pedido HTTP de geração tiver sido enviado para um slot, registar apenas no manifesto NOT\_STARTED, com modelo, braço, T/N ID, Context ID/hash, momento da suspensão, reason code e evidência. Use PRE\_SEND\_INFRASTRUCTURE, PROTOCOL\_HALT, SAFETY\_HALT ou OPERATOR\_HALT conforme a causa demonstrada; se não for possível determiná-la, use UNDETERMINED com descrição da investigação, sem imputar uma causa. Não atribuir Run ID, request ID, A6/A7, output, decisão do modelo ou veredicto Gate C; não converter em NO\_RESPONSE nem repor o slot. O slot permanece no total planeado e no denominador fixo de 5 T ou 3 N do respetivo modelo, sem contribuir para os numeradores P2/P3/P4; reportar NOT\_STARTED separadamente. Aplicar a consequência ao Gate D de WP7-5. Se A5 e a matriz dos 24 slots nunca forem fixados, documente o motivo e, quando aplicável, o manifesto de zero runs, sem criar 24 estados NOT\_STARTED.

**WP7-4 — atribuição da causa de uma falha (opção A):** para cada falha, preservar a fase/operação, inputs, ambiente e hashes pertinentes, logs, sintoma, momento, evidência disponível e eventual comparação entre baseline e variante. Atribuir INFRASTRUCTURE somente quando a evidência demonstrar falha do host, Docker, worktree/cache, harness, transporte ou serviço da API, independentemente da avaliação do patch; atribuir PATCH quando o diff ou a execução da variante demonstrar a causa (por exemplo, baseline aprovado sob as mesmas condições e variante com erro de compilação/teste atribuível à mudança); atribuir SECURITY\_POLICY quando os registos demonstrarem que uma regra de isolamento ou bloqueio deliberado impediu a operação. A observação de um bloqueio intencional é evidência da política aplicada, não prova de avaria; se o patch introduziu a operação proibida, conservar o bloqueio como evidência e atribuir a causa primária ao patch, quando demonstrado. Registar fatores concorrentes sem ocultá-los; se não for possível estabelecer a causa primária, usar UNDETERMINED com o diagnóstico realizado, sem inferir infraestrutura apenas pela etapa em que ocorreu a falha. A atribuição não modifica os veredictos Gate A/C, não autoriza retries fora de WP7-1/WP7-2 nem afasta as condições de STOP relativas à segurança do witness. Chamadas LLM não são repetidas por nenhuma dessas classes.

**WP7-5 — incompletude após A5 e par validado (opção A):** se qualquer dos 24 slots fixados no A5 permanecer NOT\_STARTED, registar a cobertura por modelo/braço e definir protocol\_decision \= REVISE no Gate D, mesmo que um modelo satisfaça P2/P3/P4; a tentativa nunca realizada impede declarar completa a execução planeada. Se já existir um par validado cuja evidência permaneça íntegra, conservar scientific\_outcome \= VALIDATED\_PAIR; a falha de infraestrutura posterior não apaga esse resultado. NO\_RESPONSE corresponde a uma tentativa iniciada, permanece no denominador e, por si só, não impõe REVISE: se não houver NOT\_STARTED, aplicam-se os demais requisitos de GO e as regras de desfecho do §12/Protocolo §13. Na ausência de par validado, classificar os demais desfechos científicos segundo a evidência disponível e as condições já definidas no §12; não atribuir INFRASTRUCTURE\_FAILURE a uma causa UNDETERMINED por presunção. A ocorrência de uma condição reservada a STOP pelo Protocolo tem prioridade sobre esta regra operacional de REVISE. Não gerar slots de reposição nem reclassificar retroativamente uma tentativa iniciada.

O STOP está reservado às condições de paragem do Protocolo: baseline/profile irreprodutível, witness não isolável com segurança ou impacto fora dos limites. Zero variantes aceites, por si só, não constituem STOP.

# **11\. Critérios P1–P7 e regra de decisão**

Esta tabela resume o Protocolo §13; em caso de dúvida operacional, consulte o contrato completo e os reason codes ali definidos.

| Critério | Métrica e denominador | Limiar/natureza |
| :---- | :---- | :---- |
| P1 — baseline | B0 equivalentes e com environment hashes correspondentes ao A1 final / 3 | 3/3; Gate A após 1.1–1.3 |
| P2 — candidate run yield | ACCEPT / 5 slots T por modelo; NO\_RESPONSE e falhas permanecem no denominador | ≥1/5 **no mesmo modelo que qualificar GO**; não é Strict ISR |
| P3 — controlos negativos | VALID\_ABSTENTION / 3 slots N por modelo | 3/3 no modelo que qualificar GO; verificação operacional exploratória |
| P4 — conformidade da Ativ. 5.1 | Respostas com schema e coerência aprovados / 5 T e / 3 N, por modelo; NO\_RESPONSE conta no denominador | ≥4/5 T **e** 3/3 N no mesmo modelo que qualificar GO; reportar também conformidade entre respostas recebidas |
| P5 — Gate B | Campos/PTC aprovados / obrigatórios; dois rótulos independentes preservados e decisão final adjudicada | 100% antes da primeira LLM |
| P6 — acordo inicial V1–V8 | Acordos A/B antes da adjudicação / pares avaliáveis, global e por critério | ≥80% desejável, não é limiar rígido de GO; Cohen κ descritivo, sem IC, só quando estimável |
| P7 — evidência A3 | Obrigações necessárias satisfeitas / obrigações identificadas | 100% antes do Gate B; não exige sub-registos irrelevantes |

Para P6, conte N/A/N/A e SKIPPED/SKIPPED separadamente; não os inclua no denominador avaliável. N/A ou SKIPPED unilateral entra como desacordo. Para pares Pass/Fail, há acordo apenas quando ambos coincidem. Calcular Cohen κ não ponderado por V1–V8 apenas se houver pelo menos dois pares comparáveis Pass/Fail e 1−Pₑ \> 0; caso contrário, κ \= N/A, nunca imputar κ \= 1. Calibração do codebook acionada por κ calculável \<0,60 é prospectiva, não altera rótulos que a acionaram; critérios novos para runs posteriores exigem nova versão pré-registrada.

**GO global.** Gate A aprovado, P7 e P5 completos, todos os slots contabilizados, nenhum NOT\_STARTED após A5 \[WP7-5\] e documentação do Gate D/A8 completa; além disso, **um mesmo modelo** deve satisfazer simultaneamente P2, P3 e P4. Os outros modelos não bloqueiam GO por falharem um limiar, mas permanecem nos seus denominadores e são reportados integralmente. Um VALIDATED\_PAIR pode coexistir com REVISE se os requisitos operacionais/documentais de GO não forem cumpridos.

**Medidas obrigatórias sem limiar numérico de GO.** Build pass rate, semantic confirmation, valid-schema abstention por braço, cobertura de respostas e NO\_RESPONSE por modelo/braço, funis de seleção e runs, tabela e percentagem de acordo inicial do Gate B, independência dos rótulos, cegamento, sobreposição de papéis, desvios e limitações. Acrescentar a concordância entre a granularidade declarada e a efetiva por modelo, com denominadores avaliáveis e casos não avaliáveis conforme A2 §7, e duração/esforço por fase conforme §7.1. A ausência desses registos impede o fecho documental de A8.

# **12\. Desfechos e fecho documental**

protocol\_decision ∈ {GO, REVISE, STOP} e scientific\_outcome ∈ {VALIDATED\_PAIR, NO\_APPLICABLE\_CANDIDATE, NO\_ACCEPTED\_VARIANT, INFRASTRUCTURE\_FAILURE} são campos distintos no A8. A ausência de candidato requer seleção concluída e adjudicada no escopo; o encerramento por falta de evidência ou por seleção incompleta exige REVISE. Uma pausa documentada não encerra o estudo por si só, e nenhum prazo global produz esse resultado automaticamente. NO\_ACCEPTED\_VARIANT descreve runs concluídos sem ACCEPT após Gate B aplicável. Se um par já validado permanece íntegro, uma falha posterior de infraestrutura não apaga o par; após A5, qualquer NOT\_STARTED exige REVISE operacional \[WP7-5\].

Gate D verifica o manifesto de todos os slots previstos; A6 para tentativas iniciadas; A7 e exatamente um veredicto Gate C por resposta recebida, ou um manifesto de zero runs se nenhuma chamada tiver sido iniciada. A8 inclui razões para todas as exclusões, funis, métricas, fiabilidade inicial, cegamento, desvios e limitações. REVISE no Gate D inicia um novo registo prévio; não cria um ciclo adaptativo de regeneração durante a execução atual.

# **13\. Versionamento e rastreabilidade técnica**

A1 e os registros externos identificam os exemplares efetivamente usados de Study Design, A2 e documentos de referência por título/ID, versão, localização, SHA-256 e timestamp. Nenhum documento contém seu próprio hash. O manifesto ambiental possui definição e serialização próprias e não incorpora documentos, resultados ou decisões administrativas ao seu hash de ambiente.

Após a fixação do conjunto, qualquer alteração de escopo, modelo, tier, operador, limiar ou regra de seleção exige registro datado da mudança, motivação e proveniência, sem reclassificar retroativamente os outputs observados. As versões dos documentos gerais v0.6.1 não se atualizam automaticamente quando se atualiza este Study Design.

A revisão metodológica deve ter um timestamp externo verificável antes da fase a que se aplica, ligado aos hashes dos exemplares. A data escrita no documento, sozinha, não prova a anterioridade. Não a retrodatar nem afirmar registo externo sem evidência. Os detalhes administrativos de revisão, registo e gestão dos materiais são tratados fora deste documento.

# **14\. Histórico de alterações e vigência**

| Data | Alteração e motivo | Aplicação |
| :---- | :---- | :---- |
| 30/10/2026 | Conjunto inicial fixado com o A1: regras da suite, mecanismo, ambiente e comparação de artefactos; janela original de cinco dias úteis a partir da selagem. | Exemplar usado na série B0, preservado integralmente com os seus hashes no A1. |
| 31/10/2026 | Consolidação: regras neste Study Design/A2; estado, preparação, evidências e pendências no registo de rastreabilidade do A1. | Organização documental; não reescreve resultados, datas ou critérios aplicados aos B0. |
| 31/10/2026 | Análise estática pode anteceder a prova ativa suplementar; runtime da Etapa 2/witness continua condicionado à prova. Fixam-se cobertura e resultados passa/falha/inconclusivo. | Alteração explícita da sequência, a registar antes de iniciar K1. Não é uma declaração de prova já realizada. |
| 31/10/2026 | Sem prazo global obrigatório; duração e esforço passam a ser observados e registados prospectivamente. Escopo, 24 slots, retries e dois ciclos REVISE\_BASELINE permanecem. | Exceção explícita à duração-alvo/agenda do Protocolo v0.6.1 para este piloto, a registar antes de K1. Não sustenta uma afirmação de viabilidade em cinco dias. |
| 31/10/2026 | A2 v1.1 explicita a classe da remoção da ação de rejeição e o V2 orientado à transformação efetiva; concordância do rótulo passa a ter reporte obrigatório. JMX é comparado por classe, contexto e impacto, mantendo contagens. | Regras prospetivas, antes de K1/Ativ. 3.1/A5; não se aplicam retroativamente a respostas. |

O registo de rastreabilidade do A1 identifica a decisão do operador, o registo externo verificável e a confirmação da sequência temporal. Não presumir aprovação adicional do PI nem a ausência de candidatos já conhecidos sem a declaração correspondente. Se uma atividade afetada já tiver começado, registar o desvio e os materiais já observados, sem apresentar a alteração como anterior. Os B0 continuam vinculados aos documentos e à política sob os quais foram executados.