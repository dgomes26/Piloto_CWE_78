from collections import Counter
from pathlib import Path
import hashlib
import json
import shutil
import zipfile

BASE = Path('/workspace/scratch/0aa857f074e0')
SOURCE = BASE / 'selection-final-20261130/delivery'
ORIGINAL_ARCHIVE = BASE / 'selection-final-20261130/Documentos_Piloto_CWE78_2026-12-02.zip'
ROOT = BASE / 'claude-context-20261203'
CONTEXT = ROOT / 'contexto_leitura'
ASSETS = SOURCE / 'originais/A1_congelado/assets'
CONTEXT.mkdir(parents=True, exist_ok=True)


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def read(name):
    return json.loads((ASSETS / name).read_bytes())


roles = {
    'artifact-policy.json': ('Detailed frozen artifact-comparison reference and normalization rules.', 'Full file required for executing or independently replaying the artifact comparator; use Study Design 7.2 for methodological reading.'),
    'java-inventory.json': ('Per-file Java inclusion/exclusion inventory.', 'Retrieve selected records for file coverage work; full inventory needed to audit coverage completely.'),
    'parser-report.json': ('Per-file parsing evidence.', 'Retrieve relevant file records for diagnosis; full file needed for an independent complete parsing audit.'),
    'raw-census.json': ('Per-report/per-test reference census.', 'Full census needed to reproduce nominal-test comparison; top-level counts are sufficient only for orientation.'),
    'reference-cache-content.json': ('Per-file reference Maven-cache content inventory.', 'Full inventory needed for complete cache-integrity comparison.'),
    'source-snapshot.json': ('Per-file tracked source snapshot identity.', 'Full inventory needed for complete snapshot-integrity comparison; retrieve relevant entries for a scoped check.'),
    'preparation.patch': ('Exact preparation patch.', 'Read when reviewing preparation changes or reconstructing the adapted baseline.'),
    'stage-specifications.json': ('Captured stage specifications.', 'Read for the declared commands, arguments and stage configuration; these do not prove active isolation on their own.'),
    'toolchain-proof.txt': ('Preserved toolchain-version output, including its diagnostics.', 'Read when reviewing toolchain provenance; this is historical output, not a fresh binary execution.'),
    'instrument/boundary-agent.jar': ('Frozen boundary instrumentation binary.', 'Exact bytes required for configured executions and binary-integrity verification.'),
    'instrument/jacocoagent.jar': ('Frozen JaCoCo instrumentation binary.', 'Exact bytes required for configured executions and binary-integrity verification.'),
    'instrument/targets.properties': ('Frozen instrumentation-target configuration.', 'Read when auditing target mappings; exact bytes required by the frozen execution setup.'),
    'instrument/safe.bin': ('Frozen SafeProcess replacement input.', 'Exact bytes required by the frozen instrumentation setup.'),
    'instrument/launcher.bin': ('Frozen launcher replacement input.', 'Exact bytes required by the frozen instrumentation setup.'),
    'inputs/native/libsqlitejdbc.so': ('Frozen native SQLite shared library.', 'Exact bytes required for configured SQLite executions and native-input verification.'),
}
asset_files = sorted(p for p in ASSETS.rglob('*') if p.is_file())
assert set(roles) == {p.relative_to(ASSETS).as_posix() for p in asset_files}
before = {p.relative_to(SOURCE).as_posix(): sha(p) for p in SOURCE.rglob('*') if p.is_file()}
a1 = json.loads((SOURCE / 'A1_Registro_Rastreabilidade.json').read_text())
for doc in a1['current_documents']:
    assert sha(SOURCE / doc['path']) == doc['sha256']

policy = read('artifact-policy.json')
inventory = read('java-inventory.json')
parser = read('parser-report.json')
census = read('raw-census.json')
cache = read('reference-cache-content.json')
snapshot = read('source-snapshot.json')
rules = policy['rules']
assert isinstance(rules, dict)
index = {
    'format': 'KURA-ASSETS-READING-INDEX-01',
    'created_on': '2026-12-03',
    'role': 'Derived reading aid only; not a replacement for frozen evidence, an execution input or a new A1.',
    'source_archive': {
        'name': ORIGINAL_ARCHIVE.name,
        'sha256': sha(ORIGINAL_ARCHIVE),
        'repository_URL_or_commit_not_supplied': True,
        'GitHub_copy_independently_verified': False,
    },
    'official_environment_sha256': a1['official_environment_hash'],
    'assets_count': len(asset_files),
    'assets_total_bytes': sum(p.stat().st_size for p in asset_files),
    'all_assets_excluded_from_this_reading_copy': True,
    'summaries': {
        'artifact_policy': {
            'format': policy['format'],
            'scope': policy['scope'],
            'reference_sha256_as_recorded': policy['reference_sha256'],
            'normalization_rule_count': len(rules),
            'normalization_rule_kinds': dict(sorted(Counter(v['kind'] for v in rules.values()).items())),
            'zip_reference_content_entries': len(policy['reference']['zip_content']),
            'zip_reference_metadata_entries': len(policy['reference']['zip_metadata']),
            'full_reference_and_rules_not_embedded': True,
        },
        'java_inventory': {'counts_as_recorded': inventory['counts'], 'per_file_records_not_embedded': True},
        'parser_report': {'counts_as_recorded': parser['counts'], 'summary_as_recorded': parser['summary'], 'syntax_criterion_met_as_recorded': parser['syntax_criterion_met'], 'per_file_records_not_embedded': True},
        'test_census': {'declared_totals_as_recorded': census['declared_totals'], 'testcase_outcomes_as_recorded': census['testcase_outcomes'], 'report_count': len(census['reports']), 'per_test_records_not_embedded': True},
        'reference_cache': {'entries': len(cache), 'per_file_records_not_embedded': True},
        'tracked_source_snapshot': {'entries': len(snapshot), 'per_file_records_not_embedded': True},
    },
    'assets': [
        {
            'path_in_full_archive': p.relative_to(SOURCE).as_posix(),
            'bytes': p.stat().st_size,
            'sha256': sha(p),
            'purpose': roles[p.relative_to(ASSETS).as_posix()][0],
            'when_full_bytes_are_needed': roles[p.relative_to(ASSETS).as_posix()][1],
        }
        for p in asset_files
    ],
    'limitations': [
        'A listed hash identifies the bytes in the preserved source package; it does not prove execution, current isolation or methodological approval.',
        'Summaries are extracted from existing records; builds, tests, parser runs, native loads and artifact comparisons were not reexecuted.',
        'A model must request any omitted file needed for a specific claim and must not represent a summary as an independent audit of that full file.',
        'Current source code and architectural evidence are still required for Stage 2; this documentation context is not a copy of the complete Kura repository.',
    ],
}
(CONTEXT / 'ASSETS_INDEX.json').write_text(json.dumps(index, ensure_ascii=False, indent=2) + '\n')

selected = [
    'Study_Design_Piloto_CWE78.md',
    'A2_OP-CWE78.md',
    'A1_Registro_Rastreabilidade.json',
    'Inicio_Etapa2.md',
    'fontes_gerais/Framework_v061.md',
    'fontes_gerais/Fichas_Operacionais_v061.md',
    'fontes_gerais/Protocolo_Piloto_v061.md',
    'fontes_gerais/Guia_do_Framework.md',
    'originais/A1_congelado/A1.json',
    'originais/A1_congelado/environment.json',
    'originais/A1_congelado/environment.canonical.json',
    'originais/A1_congelado/freeze-record.json',
    'originais/B0/B0-01.json',
    'originais/B0/B0-02.json',
    'originais/B0/B0-03.json',
    'originais/B0/series-report.json',
    'originais/gate-a-decision-01.json',
    'originais/A1_encerramento/closure-report.json',
    'originais/A1_encerramento/threat-tier-registry.json',
]
for rel in selected:
    dest = CONTEXT / rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(SOURCE / rel, dest)
    assert sha(dest) == before[rel]

readme = '''# Contexto de leitura do piloto CWE-78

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
'''
(CONTEXT / 'README.md').write_text(readme)

manifest = ''.join(f'{sha(p)}  {p.relative_to(CONTEXT).as_posix()}\n' for p in sorted(CONTEXT.rglob('*')) if p.is_file() and p.name != 'SHA256SUMS')
(CONTEXT / 'SHA256SUMS').write_text(manifest)
archive = ROOT / 'Contexto_Leitura_CWE78_2026-12-03.zip'
with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
    for path in sorted(CONTEXT.rglob('*')):
        if path.is_file():
            z.write(path, 'contexto_leitura/' + path.relative_to(CONTEXT).as_posix())
    z.write(Path(__file__), 'ferramentas/build_context_pack.py')
with zipfile.ZipFile(archive) as z:
    assert z.testzip() is None
    for line in manifest.splitlines():
        digest, rel = line.split('  ', 1)
        assert hashlib.sha256(z.read('contexto_leitura/' + rel)).hexdigest() == digest
    assert not any('/A1_congelado/assets/' in n for n in z.namelist())

after = {p.relative_to(SOURCE).as_posix(): sha(p) for p in SOURCE.rglob('*') if p.is_file()}
assert before == after, 'Source package changed'
files = [p for p in CONTEXT.rglob('*') if p.is_file()]
summary = {
    'archive': str(archive),
    'archive_bytes': archive.stat().st_size,
    'archive_sha256': sha(archive),
    'context_files': len(files),
    'context_expanded_bytes': sum(p.stat().st_size for p in files),
    'original_assets_bytes': index['assets_total_bytes'],
    'largest_asset_bytes': (ASSETS / 'artifact-policy.json').stat().st_size,
    'source_package_unchanged': True,
}
(ROOT / 'verification.json').write_text(json.dumps(summary, indent=2) + '\n')
print(json.dumps(summary, indent=2))
