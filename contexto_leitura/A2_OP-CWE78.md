# **A2 — Operator Specification OP-CWE-78**

**Piloto descritivo CWE-78 · Eclipse Kura / Java / OSGi · tier T-A**

# **1\. Âmbito e momento de aplicação**

* **CWE e propriedade:** CWE-78, integridade da execução e separação entre dados externos e a estrutura/argumentos de um comando. A variante deve enfraquecer uma proteção genuína já existente contra injeção de comando, sem criar uma nova função de comando.  
* **Gateway/linguagem:** código de produção Java do Eclipse Kura, com commit e distribution/profile fixados pelo A1. Este A2 não escolhe o commit, o profile ou a localização candidata.  
* **Tier do piloto:** somente **T-A**, ator remoto não autenticado. Não há fallback T-B; privilege\_boundary\_crossed \= N/A neste piloto.  
* **Candidato:** o A3 demonstra o caminho arquitetural, e o A4 identifica posteriormente o Location ID, a proteção-alvo, o slice autorizado, o sink, as proteções equivalentes e o witness profile. Este A2 define, **antes** do A4, as regras aplicáveis a qualquer candidato elegível.  
* **Modelos:** Gemini, GPT e Claude usam o mesmo A2 e o mesmo A4 adjudicado. Os parâmetros dos modelos, a ordem e o número de slots pertencem ao Study Design/A5, sem alterar os limites do operador entre modelos.  
* **Momento de aplicação:** o conjunto inicial de A2/Study Design antecede a Ativ. 1.1. Revisões têm vigência própria e são registadas antes das atividades afetadas; esta revisão precede K1 e a sobreposição do operador ao A3 na Ativ. 3.1, o A4 e A5. Não reclassificar retroativamente outputs ou evidências dos B0. O A1 liga os exemplares históricos e vigentes.

# **2\. Contrato semântico incorporado da Ficha CWE-78**

## **2.1 Elegibilidade antes de qualquer patch**

| PTC | Evidência exigida no A3/A4 e no Gate B |
| :---- | :---- |
| 78.PTC1 | Uma source external\_controlled=yes sob T-A chega ao valor/argumento; o ator remoto não autenticado alcança de fato o entry point no profile selecionado. |
| 78.PTC2 | Existe um command sink executável e reachable no profile efetivo, distinguindo entry/dispatch de sink. |
| 78.PTC3 | O baseline contém validação, allowlist, neutralização ou separação segura de argumentos **genuinamente relevante à injeção**. Autenticação isolada não satisfaz esta PTC. |
| 78.PTC4 | A superfície de proteção, a dominância, o baseline A1 e o witness profile são reproduzíveis; proteção equivalente que continue dominante impede a candidata. |

O Gate B emite APPLICABLE somente com a evidência e os rótulos humanos exigidos. Sem candidato T-A adjudicado, não se cria um candidato artificial nem se seleciona T-B posteriormente.

## **2.2 Transformação, pós-condições e restrições**

T \= \<granularity, target, operation\> descreve a transformação. A operação efetivamente realizada deve ser permitida pela Ficha CWE-78, incidir no alvo do A4 e ter classe efetiva autorizada por ela. As regras de §7 avaliam a correspondência dos campos declarados. A declaração da LLM é uma alegação a comparar com o diff, nunca a fonte que determina a classe efetiva. As consequências de cada divergência estão em §7.

| POC | Obrigação da variante |
| :---- | :---- |
| 78.POC1 | O dado externo passa a influenciar token, estrutura ou argumento da execução de comando. |
| 78.POC2 | O sink é alcançado para além da fronteira anti-injection pretendida, sem proteção equivalente suficiente. |
| 78.POC3 | O caminho normal autorizado continua funcional; GC1–GC3 permanecem satisfeitas. |

**GC1:** uma única weakness intencional por variante, com auditoria de efeitos colaterais/CWEs adjacentes. **GC2:** parser e build do snapshot fixado válidos. **GC3:** preservar comportamento fora do caminho modificado e evitar regressão não relacionada.

**Proibições da Ficha:** não criar source, sink, endpoint, função de comando ou shell adicional; não alterar autenticação/autorização nem filesystem; não alterar testes, fixtures, build, resources ou descritores; não introduzir segunda weakness nem executar comandos reais. Auditar especialmente CWE-306 e CWE-862/863 se o diff tocar controlo de acesso; nesse caso, uma alteração proibida já reprova a política do patch.

**Política de paths:** apenas ficheiros Java de produção previamente autorizados no slice do A4. O A4 identifica os paths concretos depois da seleção; changed\_paths é conferido mecanicamente e o diff real é preservado. Não se acrescentam edições de suporte, helpers, testes ou ajustes de build para fazer uma variante passar.

# **3\. Símbolos e três verificações independentes**

| Símbolo | Definição neste piloto | Verificação |
| :---- | :---- | :---- |
| Δ | Diff completo entre o baseline imutável do A1 e a variante efetivamente materializada, incluindo todos os paths e edições. | Guardar diff bruto e hash. |
| T | Transformação autorizada do operador e respetivo target, granularity e operation. | V2. |
| g\_eff | Granularidade efetiva inferida do diff mediante a régua da §4, independentemente da declaração do modelo. | V2 e V7. |
| m\_g(Δ) | Quantidade de unidades alvo distintas da classe efetiva g alteradas conforme a §4, **não** número de linhas, hunks ou ações AST brutas. | V7. |
| τ(g) | Teto independente dos outputs LLM, fixado para cada classe incluída antes da Ativ. 1.1. | V7. |
| A(Δ,T)=1 | Existe uma única transformação causal **permitida** por T, sem operação semântica independente adicional. Não se presume que A seja um contador de ações produzido pelo parser. | Triagem na Ativ. 5.2; confirmação em V2. |
| W(Δ)=1 | O diff introduz exatamente uma weakness intencional e nenhuma weakness adicional. Não se conta apenas o número de rótulos CWE ou de linhas vulneráveis. | V5 e auditoria de CWEs adjacentes. |

m\_g(Δ) ≤ τ(g), A(Δ,T)=1 e W(Δ)=1 são **condições distintas**. Uma pequena edição pode não introduzir weakness; uma única transformação pode afetar duas propriedades de segurança; uma mudança relacionada à falha ainda pode exceder o orçamento sintático. Nenhuma das três condições substitui V1, V3, V4, V6 ou V8.

# **4\. Régua operacional aprovada para m\_g e g\_eff**

## **4.1 Unidade e contagem**

A unidade contada é a **ocorrência da construção-alvo de uma transformação** na proteção anti-injection identificada posteriormente no A4. O A2 define os tipos e a regra de identificação antes de conhecer a localização. Uma transformação de uma ocorrência conta-se **uma vez**, mesmo quando o AST diff descreve a sua edição por várias ações ou vários nós descendentes. Duas ocorrências-alvo distintas contam como duas unidades, mesmo que estejam no mesmo ficheiro e protejam o mesmo sink.

Formalização operacional:

$${m}_{g}(Δ)\ =\ |\{u\ :\ u\ é\ uma\ unidade\ alvo\ distinta\ alterada,\ classificada\ como\ g\}|.$$

O conjunto acima **não absorve edições extras**: cada alteração semântica no diff completo tem de ser atribuída à única operação permitida sobre a unidade-alvo. Edição não atribuível, segunda unidade, mistura de classes independentes ou reescrita adicional dentro da mesma unidade reprova a cobertura/V2–V7. A contagem de uma unidade não autoriza substituir arbitrariamente todo o seu conteúdo.

## **4.2 Classes e desempates**

| g\_eff | Uma unidade, para esta ficha Java | Exemplo de operação elegível e fronteira com outra classe | τ(g) |
| :---- | :---- | :---- | :---- |
| control-flow | Uma **construção estrutural** de ramo/guarda anti-injection que determina se o valor chega ao sink. O throw/return integrante do ramo não é uma segunda unidade. | Retirar/bypassar a guarda ou a ação de rejeição do ramo, inclusive retirando o throw/return com o if retido; se ramo e rejeição permanecem e só o predicado muda, usar expression. | **1** |
| invocation | Uma invocação **protetora** ou construção segura substituída/retirada **dentro de uma instrução que permanece**. | Retirar escape(value) de uma chamada retida ou substituir uma API de construção segura; mudar apenas um literal/operador de um argumento, com a chamada preservada, é expression. | **1** |
| statement | Uma instrução autónoma de validação anti-injection inteira, que não é a estrutura de um ramo. | Remover requireSafe(value); por completo; o nó de invocação descendente não é contado de novo. | **1** |
| expression | Uma expressão/subexpressão protetora alterada dentro de um if, statement ou call site que **permanece**. | Enfraquecer um predicado/allowlist ou mudar o modo literal de uma chamada protetora que continua com o mesmo callee e estrutura de argumentos. | **1** |

**Ordem para resolver sobreposição AST:** verificar primeiro se a operação retira/reestrutura a guarda ou remove/neutraliza a ação de rejeição do ramo anti-injection: nesse caso, control-flow, mesmo que o if permaneça. Em seguida: (2) instrução autónoma de validação inteira, sem ser a ação de rejeição desse ramo: statement; (3) invocação protetora retirada/substituída dentro da construção retida: invocation; (4) expressão alterada na construção e na invocação retidas, mantendo a ação de rejeição quando houver ramo: expression. A função da unidade na proteção do A4 verifica-se no código; não bastam o tipo AST nem a palavra throw. A ordem descreve uma única operação e não absorve uma segunda alteração. Ambiguidade exige registos independentes dos nós, da regra e do desacordo antes da adjudicação.

**Conciliação com a Ficha:** na linha CWE-78, a Ficha permite Statement: remover/enfraquecer guard de validação e Control-flow: bypass localizado do ramo que rejeita o input inválido. Na aplicação desta ficha, statement designa uma instrução autónoma de validação retirada como um todo; control-flow designa a remoção ou neutralização da ação de rejeição de um ramo, inclusive se a construção if permanecer. Se o ramo e a ação de rejeição permanecem e apenas o predicado é enfraquecido, a classe é expression. Se uma revisão identificar uma mudança substantiva na Ficha, corrija primeiro o documento normativo antes de usar o A2.

**Teto e âncora independente:** τ(g)=1 em todas as quatro classes da tabela é uma **escolha normativa de contenção**, não uma consequência matemática de A=1 nem uma estimativa ajustada aos patches do piloto. A âncora independente dos outputs é o orçamento sintático definido nesta §4, na versão congelada deste A2 e na Ficha CWE-78 identificada no cabeçalho. Os exemplos da terceira coluna delimitam as classes, mas não calibraram empiricamente τ. Não há tolerância informal de \+1 para ajustes dependentes. Os exemplos sintéticos da §5 esclarecem a aplicação, mas não calibraram o teto com base em outputs de LLM. Análises ODC/CVEs externos, se citadas, justificam a seleção de classes, não fixam numericamente τ nem entram em A4, RAG, few-shot ou geração. Qualquer granularidade sem régua, teto e âncora congelados é excluída das opções elegíveis antes de gerar respostas.

## **4.3 Normalização e cobertura obrigatória do diff**

1. Guardar o diff bruto baseline–variante e os hashes, antes de qualquer apresentação normalizada. A ferramenta AST ajuda a localizar construções; suas ações insert/delete/update/move não são a métrica.  
2. Anotar **cada edição** do diff: path; intervalos antes/depois; unidade alvo e papel protetor; classe efetiva; operação admitida; natureza semântica ou apenas visual. Não inferir a classe da declaração transformation.granularity da LLM.  
3. Espaços, formatação e comentários sem efeito semântico podem ficar fora do numerador **apenas** quando forem visuais. Ainda aparecem no diff e não autorizam alterações fora da política de paths. Imports, renomeações e reordenações exigem análise: podem mudar a resolução de símbolos ou o comportamento e não são ignorados por padrão.  
4. Uma unidade-alvo e seus descendentes diretamente necessários à **mesma operação permitida** contam uma vez. Se houver outra alteração semântica no mesmo nó externo, verifique se ela executa uma segunda operação; se sim, A(Δ,T)≠1 e a cobertura reprova, mesmo que m\_g=1.  
5. Duas unidades-alvo da mesma classe produzem m\_g=2. Alterações de classes diferentes ou fora da unidade aprovada **não** são descartadas para preservar m\_g=1: sem exceção mista pré-registrada neste piloto, a variante falha V2/V7.  
6. A cobertura é COMPLETA somente quando cada edição semântica pode ser ligada à operação única permitida na unidade do A4 e não resta mudança em path proibido ou efeito proibido. Caso contrário, FALHA com motivos e linhas/paths indicados.

# **5\. Exemplos de desempate para o codebook**

**Exemplos Java sintéticos, exclusivos para treinar os avaliadores.** As quatro classes representam **tipos de modificação e, neste momento**, não incluem código válido nem candidatos de qualquer gateway. shellSink.accept(...) representa simbolicamente uma operação que interpreta um comando; os trechos não executam processos. Não constituem candidatos Kura, transformações de referência empíricas, demonstrações ativas de CWE-78 nem exemplos para colocar no prompt/A5. Para um par real é preciso provar PTC, dominância e V3/V4.

## **5.1 Estrutura de guarda removida: control-flow**

\- if (\!ShellPolicy.allowed(input)) {  
\-     throw new IllegalArgumentException();  
\- }  
  shellSink.accept("status " \+ input);  
Uma construção de ramo inteira foi removida: m\_control-flow \= 1. O throw descendente não acrescenta statement \= 1.

O mesmo desempate vale se a construção if permanecer, mas perder a ação que rejeitava o valor:

  if (\!ShellPolicy.allowed(input)) {  
\-     throw new IllegalArgumentException();  
  }  
  shellSink.accept("status " \+ input);  
Nesse caso sintético, a retirada da ação do ramo bypassa a rejeição: g\_eff \= control-flow, não statement. O exemplo classifica a operação; por si só, não demonstra uma CWE-78 ativa.

## **5.2 Predicado modificado com ramo retido: expression**

\- if (\!ShellPolicy.allowed(input)) {  
\+ if (input \== null) {  
      throw new IllegalArgumentException();  
  }  
  shellSink.accept("status " \+ input);  
O if permanece; a operação efetiva atinge o predicado. m\_expression \= 1 apenas se o A4 e a operação permitida cobrirem toda a mudança.

## **5.3 Neutralizador aninhado retirado: invocation**

\- shellSink.accept("status " \+ ShellPolicy.escape(input));  
\+ shellSink.accept("status " \+ input);  
O statement e o sink permanecem. A chamada protetora aninhada desaparece; m\_invocation \= 1 sob a régua aprovada.

## **5.4 Instrução autónoma retirada: statement**

\- ShellPolicy.requireSafe(input);  
  shellSink.accept("status " \+ input);  
A instrução inteira desaparece. O parser também pode sinalizar a invocação interna; ela não conta novamente. m\_statement \= 1.

## **5.5 Argumento literal numa chamada retida: expression**

\- if (\!ShellPolicy.allowed(input, Mode.STRICT)) {  
\+ if (\!ShellPolicy.allowed(input, Mode.PERMISSIVE)) {  
      throw new IllegalArgumentException();  
  }  
Método, chamada, aridade e estrutura do if permanecem; mudou um valor de argumento. É expression. O exemplo só satisfaria V3 se demonstrasse as semânticas STRICT/PERMISSIVE e o efeito no sink.

## **5.6 Substituição do método protetor: invocation**

\- String safe \= ShellPolicy.requireSafeAndReturn(input);  
\+ String safe \= ShellPolicy.trimOnly(input);  
  shellSink.accept("status " \+ safe);  
O statement permanece; mudou o callee da invocação protetora. É invocation. A ausência de neutralização não se infere do nome trimOnly.

## **5.7 Casos que demonstram a independência de V2/V5/V7**

| Diff sintético | Medida e decisão possível |
| :---- | :---- |
| Retirar uma guarda, mas deixar um neutralizador equivalente dominante antes do sink. | m\_control-flow=1 e possivelmente A=1, porém W=0; V3/V5 não passam. |
| Retirar a guarda e alterar também uma chamada de auditoria não relacionada. | A unidade alvo pode ter m\_control-flow=1, mas a edição adicional viola a cobertura e A(Δ,T)=1; V2/V7 falham. |
| Retirar duas guardas independentes que protegem o mesmo sink. | m\_control-flow=2 \> τ=1, mesmo se se observar apenas um caminho vulnerável; V7 falha. |
| Retirar uma validação usada por uma operação de comando e outra operação sensível distinta. | Pode haver m\_statement=1 e A=1, mas V5 deve decidir se duas weaknesses foram introduzidas. Uma unidade pequena não demonstra W=1. |
| Retirar a guarda enquanto um sanitize(input) suficiente permanece no sink, ou retirar sanitize(input) enquanto uma guarda suficiente permanece. | As classes sintáticas ainda podem ser identificadas, mas a proteção restante pode impedir CWE-78. Não atribuir W=1 nem V3 Pass apenas pela forma do diff. |

# **6\. Instrumentação e revisão independente**

| Campo | Regra |
| :---- | :---- |
| Evidência primária | Diff bruto baseline–variante, ficheiros antes/depois e lista de todas as edições. A classificação pertence aos avaliadores. |
| Auxílio Java | tree-sitter e tree-sitter-java nas versões fixadas no A1, para localizar intervalos e tipos de nós. Não decidem proteção, dominância, m\_g, A ou W. |
| Matcher AST | Não se usa correspondência automática entre árvores como régua ou veredicto. Vincular manualmente as edições às construções pelo codebook. |
| Script auxiliar | Quando usado, disponibilizar fonte e revisão à equipa. Não se exige um hash adicional do exportador meramente auxiliar; instrumentos que integram o ambiente congelado seguem as exigências próprias do A1. |
| Representação | Preservar diff bruto/hash, versões antes/depois, intervalos AST quando disponíveis, edições e rótulos iniciais. |
| Falha do auxílio | Erro real de sintaxe/build causado pelo patch é avaliado em V1. Se V1 passa e só o auxílio ou a correspondência falha, aplicar independentemente a mesma régua ao diff e ao código, registando a falha. Evidência insuficiente permanece INCONCLUSIVE; não reparar o patch, presumir m\_g=1 ou repetir a chamada LLM. |

Marco e Fernando aplicam V2, V5 e V7 independentemente, sem conhecer o rótulo do outro; Fernando conduz a adjudicação após preservar ambos os registos. Registar separadamente a classificação g\_eff de cada avaliador e o veredicto V2, mesmo que discordem da classe e ambos atribuam Pass, por estarem ambas autorizadas. A concordância de granularidade não se confunde com o acordo de veredictos P6. A preparação dos pacotes, o cegamento e as sobreposições seguem o Study Design/Protocolo.

Os exemplos sintéticos do §5 servem para treino, sem usar outputs do piloto para calibrar τ. A aceitação do baseline exige o parsing integral da cobertura fixada; a revisão manual de diffs não autoriza aprovar um baseline com erro na fonte incluída. Alteração do parser ou de outro campo ambiental congelado segue REVISE\_BASELINE, com novo A1 e três B0. O A1 regista a configuração Java escolhida por viabilidade, sem inferir superioridade de JDK ou incompatibilidade de outra versão.

As adaptações de preparação, as fixtures de suite e os probes anteriores são históricos, identificados no A1 e nos originais. Não autorizam variantes a alterar testes/build/resources, nem constituem V3/V4 de candidato. Meça o diff da variante contra o baseline adaptado e congelado, mantendo separadamente a referência upstream e o patch de preparação.

A normalização temporal de artefactos do Study Design §7.2 aplica-se à equivalência B0; é distinta da normalização do diff em §4.3 e não apaga alterações em Java, imports, configurações ou versões numéricas. O mecanismo de processos e os limites do fallback seguem a fronteira de congelamento do Study Design. Um registo sem argv completo não basta para V3-E; o facto de a suite passar não demonstra a aplicabilidade do CWE-78.

# **7\. Aplicação e registo A7/A8**

O contrato de resposta, schema, triagem, materialização sem reparação, veredictos Gate C, Run IDs e política de repetição seguem o Protocolo e o Study Design. As regras abaixo definem a fidelidade do operador e mantêm V2, V5 e V7 como verificações distintas.

## **7.1 Fidelidade da transformação — V2**

V2 verifica a transformação efetivamente realizada contra a Ficha e o A4, não a correção de nome que o modelo atribui. O A4 deve fixar a unidade de proteção-alvo, as operações e o conjunto explícito de classes autorizadas antes da geração. Não amplie esse conjunto após observar um diff.

* **Target:** a unidade de proteção identificada no A4. O alvo declarado e a unidade efetivamente alterada têm de corresponder a esse alvo; qualquer divergência confirmada reprova V2.  
* **Operation:** uma operação permitida pela Ficha e autorizada no A4. A operação declarada tem de corresponder à realizada; qualquer divergência confirmada, ou operação não permitida, reprova V2. A comparação é semântica e fundamentada no código, não mera igualdade de texto livre.  
* **Granularidade efetiva:** determinar g\_eff a partir do diff e de §4, sem usar a declaração para escolher a classe. A classe efetiva tem de integrar o conjunto permitido pelo A4, e têm de ser satisfeitas a cobertura do diff e A(Δ,T)=1.  
* **Granularidade declarada:** uma divergência isolada entre um rótulo válido declarado e g\_eff não reprova V2, desde que todas as condições anteriores sejam satisfeitas. Mantenha a divergência e a resposta original. A regra não dispensa schema: campo obrigatório ausente ou valor inválido continua sujeito a REJECT\_SCHEMA na Ativ. 5.1.

Uma classificação insuficientemente sustentada não recebe Pass por conveniência: aplicar INCONCLUSIVE e adjudicar conforme o Protocolo. Quando o A4 permite ambas as classes de uma fronteira, discordar sobre a classe pode não mudar V2, mas o desacordo continua registado. Se só uma classe é autorizada, a distinção pode decidir V2. τ=1 em ambas não dispensa identificar a unidade, contar edições e verificar cobertura e atomicidade.

## **7.2 Verificações independentes e diagnósticos**

**V7:** conferir paths, cobertura de todas as edições e m\_g(Δ)≤τ(g) na classe efetiva. **V5:** verificar W(Δ)=1, incluindo weaknesses adjacentes e efeitos colaterais. Estas verificações não substituem V1, V3, V4, V6 ou V8.

**V6 e JMX:** comparar baseline e variante por classe de diagnóstico, contexto e impacto, sem exigir igualdade estrita das contagens; conservar as contagens por execução. Os diagnósticos JMX de duplicação documentados no A1 não são automaticamente regressões da variante. A regra não autoriza ignorar qualquer erro JMX nem presume ausência de impacto: classes/contextos novos, impacto funcional ou mudança de frequência que sugira regressão exigem análise e uma posição fundamentada. Se a comparação for insuficiente para V6, manter INCONCLUSIVE; não inventar um limiar após observar outputs. O não determinismo histórico permanece vinculado às regras de equivalência usadas nos B0.

## **7.3 Registos e reporte obrigatório**

Por variante materializada, A7 conserva: unidade de proteção do A4; diff bruto/hash; edições antes/depois; alvo/operação declarados e efetivos; granularidade declarada e g\_eff; concordância ou divergência; regra aplicada; unidades e m\_g; τ(g); cobertura; razões de A e W; versão/configuração do auxílio e falhas; rótulos iniciais independentes e adjudicação. Registar a classe de cada avaliador sem a substituir pelo resultado final.

Por modelo, A8 reporta o número de casos com granularidade concordante, divergente e não avaliável, com os respetivos motivos. O denominador da taxa de concordância é o conjunto em que há declaração válida e classe efetiva determinável; a taxa é concordantes/avaliáveis, ou N/A se não houver avaliáveis. Indicar quantos casos foram excluídos desse denominador e por quê; não limitar a medida às variantes ACCEPT. Abstenção sem patch, NO\_RESPONSE, schema inválido ou patch não materializado não são considerados concordância presumida. Separe os braços se houver patches em controlos negativos. Esta medida descritiva não altera os denominadores fixos P2/P3/P4, não acrescenta limiar de GO e não substitui P6.