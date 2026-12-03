# Contexto de leitura do piloto CWE-78

Esta pasta é uma seleção para leitura e planeamento com um assistente. Os documentos vigentes são Study Design, A2 v1.2 e A1_Registro_Rastreabilidade.json, revisão de 30/11/2026 entregue em 02/12/2026. Não é um novo baseline nem um pacote executável.

## Como vincular no Claude

Extraia este ZIP numa nova pasta do repositório, por exemplo `contexto_leitura/`. Na seleção de ficheiros da integração GitHub do Claude, marque essa pasta em vez da pasta completa de evidências e depois sincronize. Mantenha o ZIP completo e `originais/A1_congelado/assets/` no arquivo de evidências, fora da seleção de contexto. Não é necessário apagar, editar ou retirar esses ficheiros do Git para diminuir o contexto.

Evite carregar em simultâneo o ZIP completo, a sua extração e cópias Word/PDF/Markdown dos mesmos documentos. Para leitura, os Markdown desta pasta são suficientes. A dimensão comprimida de um ZIP não corresponde à quantidade de texto dos ficheiros extraídos. Não se garante que qualquer seleção caiba num contexto já ocupado; se necessário comece pelos quatro ficheiros principais e adicione as referências por tarefa.

## O que ler primeiro

1. `Inicio_Etapa2.md` apresenta as decisões e as condições de entrada.
2. `Study_Design_Piloto_CWE78.md` contém as regras atuais.
3. `A2_OP-CWE78.md` contém o operador efetivo.
4. `A1_Registro_Rastreabilidade.json` contém estado, evidências e pendências.
5. `fontes_gerais/` contém os quatro documentos gerais históricos v0.6.1 referenciados no A1.

`originais/` contém apenas pequenos registos de prova selecionados. O A1 congelado e o freeze-record são históricos; não substituem o registo de rastreabilidade nem os documentos atuais.

## Porque assets ficou fora do contexto

Na cópia completa analisada, a pasta tem 15 ficheiros e 58.985.561 bytes. O maior é `artifact-policy.json`, com 50.549.046 bytes. Inclui a referência detalhada de comparação de artefactos; não é necessário lê-la integralmente para compreender as regras de seleção ou planear K1. Os demais inventários grandes enumeram ficheiros, testes e hashes; os binários são inputs de reprodução.

`ASSETS_INDEX.json` identifica cada ficheiro original por caminho, tamanho, SHA-256, finalidade e situação em que os bytes completos são necessários. Contém resumos dos inventários e relatórios, sem substituir os originais. Uma auditoria completa ou execução pode exigir os originais. Para K1 e atividades posteriores, trazer também o código e os metadados Kura pertinentes, à medida que cada tarefa os exige.

Não alterar nem truncar `artifact-policy.json`, os inventários ou os binários do conjunto congelado para os fazer caber. As referências a ficheiros omitidos continuam válidas no pacote completo; a sua ausência desta seleção é deliberada e não significa que a evidência tenha sido examinada pelo assistente.

## Instrução sugerida ao assistente

> Utilize esta pasta como contexto documental de leitura. As regras vigentes estão no Study Design e no A2; o A1 mantém evidências e pendências. Os assets completos estão preservados fora do contexto e identificados em ASSETS_INDEX.json. Se uma conclusão exigir um original omitido, peça o ficheiro ou um extrato delimitado e declare o que não verificou. Não alegue auditoria integral a partir dos resumos. Esta conversa é apoio à pesquisa e não é um prompt nem uma chamada experimental do A5.

## Proveniência

A seleção foi construída a partir do pacote `Documentos_Piloto_CWE78_2026-12-02.zip` entregue nesta conversa. A cópia adicionada pelo operador ao GitHub não foi inspecionada: não foi fornecido o URL/commit do repositório. Os ficheiros copiados mantêm os bytes originais. Nenhum campo do environment hash, A1 selado, política ou resultado B0 foi alterado. O resumo não resolve pendências de registo, ratificação, composição ou isolamento.

A documentação oficial do Claude descreve `Configure files` e `Sync` para selecionar e atualizar ficheiros/pastas: https://support.claude.com/en/articles/10167454-use-the-github-integration (consultada em 03/12/2026).
