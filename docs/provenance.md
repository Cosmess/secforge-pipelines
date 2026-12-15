# Proveniência de distribuições — M4

Disponível no desenvolvimento pós-v0.1.0; decisões e limites em [ADR 0012](adr/0012-assinatura-e-proveniencia.md). A release v0.1.0 é imutável e não possui atestação.

## Gerar

O workflow **Proveniência de distribuições** (`provenance.yml`) é manual (`workflow_dispatch`) e só atesta a partir de `main`. Ele constrói wheel e sdist duas vezes, exige igualdade byte a byte, atesta os dois arquivos (SLSA Build Provenance v1 via Sigstore) e anexa distribuições e bundle ao run por sete dias. Não publica release.

## Verificar

Baixe os artifacts do run e verifique com um `gh` confiável fora da pasta baixada:

```bash
security-pipeline verify-release \
  --dist ./provenance-dist --repo Cosmess/secforge-pipelines --gh "$(command -v gh)" \
  [--source-digest <sha do commit>] [--bundle ./provenance-bundle/<arquivo>.jsonl]
```

Retorna 0 somente se SHA256SUMS bate e cada distribuição tem atestação válida do workflow `provenance.yml` em `refs/heads/main` por runner hospedado; 1 se não foi possível comprovar (`unverified`); 2 para entrada inválida. Sem `--bundle` o `gh` consulta a API do GitHub (requer `GH_TOKEN` ou login). Equivalente manual: `gh attestation verify <arquivo> --repo Cosmess/secforge-pipelines --signer-workflow Cosmess/secforge-pipelines/.github/workflows/provenance.yml --source-ref refs/heads/main`.

## O que isso garante

- A distribuição foi construída por aquele workflow, naquele commit/ref, em runner hospedado pelo GitHub, e os bytes não mudaram depois.
- Corresponde a SLSA Build **L2**, não L3.

## O que não garante

- Que o código, as dependências ou os scanners estão livres de vulnerabilidades.
- Proveniência de SBOM, imagens ou evidências, nem da release v0.1.0.
- Proteção se um mantenedor com permissão de merge em `main` alterar o código ou o workflow antes do build; rulesets e revisão continuam necessários.
