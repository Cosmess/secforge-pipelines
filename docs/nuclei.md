# Nuclei em laboratório

Capacidade opcional do M4, ainda não incluída na release v0.1.0. Nuclei 3.11.1 (MIT) executa um template HTTP central revisado contra serviço iniciado pelo core em `127.0.0.1`, com porta efêmera. Não aceita URL externa, templates do consumidor ou credenciais.

O template detecta somente o marcador de depuração deliberado de `/health`. Esse controle valida execução, normalização e bloqueio; não representa cobertura de CVEs ou avaliação de uma aplicação de produção. O check **Nuclei Lab** é independente do **Security Gate** obrigatório.

## GitHub Actions

O workflow reutilizável `.github/workflows/nuclei-lab.yml` aceita `mode` (`safe` ou `vulnerable`) e `artifact-prefix` (até 48 caracteres alfanuméricos, hífen ou underscore). Consumidores devem fixar o workflow por SHA completo revisado. O core interno já está fixado por SHA completo.

O modo `safe` deve concluir sem finding; `vulnerable` deve reprovar com um finding high. Cada execução exige requisição HTTP realmente observada pelo servidor. Falha de integridade, versão, parsing, timeout ou ausência de requisição impede aprovação. O workflow não executa código do consumidor.

São publicados apenas `report.json` e `report.md`, por sete dias, com origem do run e tentativa. Não são publicados requests, responses, headers, URL/porta ou templates codificados. O perfil `nuclei-lab` exige conclusão do scanner e bloqueia qualquer high. Não deve ser usado para aprovar a política default de SAST/SCA/secrets.

## Execução local

Instale o binário da release oficial fora do diretório consumidor e confira o checksum antes de executá-lo. Os checksums dos arquivos compactados verificados estão em `tools/nuclei-integrity.json`. O argumento abaixo exige o SHA-256 do **executável extraído**, com prefixo `sha256:`, não o checksum do ZIP.

```text
security-pipeline nuclei-lab --binary CAMINHO_ABSOLUTO --binary-sha256 DIGEST_DO_EXECUTAVEL --mode safe --output DIRETORIO_DE_RELATORIOS
```

Códigos: 0 aprovado, 1 finding bloqueado, 2 entrada/erro operacional, 3 scanner incompleto. Requer POSIX e permissão para abrir um servidor no loopback. Não há flags de alvo ou template externo.

## Limites

Atualização automática, Interactsh, redirects e probing desabilitados; somente HTTP, sem habilitar code/headless/fuzzing. Uma instância, concorrência 1, dois requests/s, timeout de request de três segundos e limite global de 45 segundos para o scan. O template central próprio não é assinado pelo catálogo ProjectDiscovery; sua confiança vem do checkout fixado e do digest registrado.

Expansão para ambientes reais exige escopo autorizado, allowlist, política de resolução/redirects e ADR próprios. Consulte o [ADR 0009](adr/0009-nuclei-laboratorio.md) e [documentação oficial](https://docs.projectdiscovery.io/opensource/nuclei/running).
