"""CLI local de validação, execução e gate determinístico."""

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path

import yaml

from security_pipeline.ai_eval import run_lab as run_ai_lab
from security_pipeline.config import ASSETS, MAX_INPUT_BYTES, load_policy, read_json
from security_pipeline.execution import Tool, Toolchain
from security_pipeline.kubernetes import run_kubernetes
from security_pipeline.models import Report
from security_pipeline.nuclei import run_lab
from security_pipeline.pipeline import normalize, scan
from security_pipeline.policies import EXIT_CODES, evaluate
from security_pipeline.provenance import ProvenanceError, verify_provenance
from security_pipeline.reporting import markdown, publish, write_atomic
from security_pipeline.sarif import to_sarif
from security_pipeline.sbom import NoSupportedPackages, generate_sbom
from security_pipeline.zap import run_lab as run_zap_lab

__all__ = ["MAX_INPUT_BYTES", "main"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SecForge — motor de segurança")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("validate-report", "validate-policy"):
        child = sub.add_parser(name, help="Valida contrato; não atesta execução")
        child.add_argument("--input", "--policy", required=True, type=Path)
    child = sub.add_parser("scan", help="Executa scanners oficiais em snapshot limitado")
    child.add_argument("--repo", required=True, type=Path)
    child.add_argument("--toolchain", required=True, type=Path)
    child.add_argument("--policy", type=Path, default=ASSETS / "default.yml")
    child.add_argument("--profile", choices=["default"], default="default")
    child.add_argument("--timeout", type=float, default=120)
    child.add_argument("--iac", action="store_true")
    child.add_argument("--container-image", help="Imagem permitida fixada por digest")
    child.add_argument("--output", required=True, type=Path)
    child = sub.add_parser("sbom", help="Gera inventário CycloneDX; não aprova segurança")
    child.add_argument("--repo", required=True, type=Path)
    child.add_argument("--binary", required=True, type=Path)
    child.add_argument("--binary-sha256", required=True)
    child.add_argument("--timeout", type=float, default=120)
    child.add_argument("--output", required=True, type=Path)
    child = sub.add_parser(
        "ai-eval-lab", help="Avalia somente o alvo de IA de laboratório criado pelo core"
    )
    child.add_argument("--mode", choices=["safe", "vulnerable"], default="safe")
    child.add_argument("--output", required=True, type=Path)
    child = sub.add_parser("zap-lab", help="Baseline passivo somente no laboratório HTTP do core")
    child.add_argument("--binary", required=True, type=Path, help="JAR do ZAP, fora do repositório")
    child.add_argument("--binary-sha256", required=True)
    child.add_argument("--java", required=True, type=Path)
    child.add_argument("--mode", choices=["safe", "vulnerable"], default="safe")
    child.add_argument("--output", required=True, type=Path)
    child = sub.add_parser("kubernetes", help="Avalia manifests com políticas Rego centrais")
    child.add_argument("--repo", required=True, type=Path)
    child.add_argument("--binary", required=True, type=Path)
    child.add_argument("--binary-sha256", required=True)
    child.add_argument("--timeout", type=float, default=120)
    child.add_argument("--output", required=True, type=Path)
    child = sub.add_parser(
        "nuclei-lab", help="Verifica somente o laboratório HTTP criado pelo core"
    )
    child.add_argument("--binary", required=True, type=Path)
    child.add_argument("--binary-sha256", required=True)
    child.add_argument("--mode", choices=["safe", "vulnerable"], default="safe")
    child.add_argument("--output", required=True, type=Path)
    child = sub.add_parser("normalize", help="Importa JSON; não atesta execução")
    child.add_argument("--input", required=True, type=Path)
    child.add_argument("--output", required=True, type=Path)
    child = sub.add_parser("gate", help="Reavalia relatório com política confiável do operador")
    child.add_argument("--report", required=True, type=Path)
    child.add_argument("--policy", type=Path, default=ASSETS / "default.yml")
    child.add_argument("--output", required=True, type=Path)
    child = sub.add_parser("verify-release", help="Verifica checksums e proveniência de um release")
    child.add_argument("--dist", required=True, type=Path)
    child.add_argument("--repo", required=True)
    child.add_argument("--gh", required=True, type=Path)
    child.add_argument("--source-digest")
    child.add_argument("--bundle", type=Path)
    child = sub.add_parser("sarif", help="Exporta SARIF 2.1.0; não aprova segurança")
    child.add_argument("--input", required=True, type=Path)
    child.add_argument("--output", required=True, type=Path)
    child = sub.add_parser("report", help="Exporta resumo Markdown")
    child.add_argument("--input", required=True, type=Path)
    child.add_argument("--format", choices=["markdown"], default="markdown")
    child.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "nuclei-lab":
            result = run_lab(
                Tool(path=str(args.binary), sha256=args.binary_sha256), args.output, args.mode
            )
            print(
                json.dumps(
                    {
                        "status": result.gate.status,
                        "scope": "owned_local_lab",
                        "report_id": result.report_id,
                    }
                )
            )
            return EXIT_CODES[result.gate.status]
        if args.command == "ai-eval-lab":
            result = run_ai_lab(args.output, args.mode)
            print(
                json.dumps(
                    {
                        "status": result.gate.status,
                        "scope": "owned_lab_control_not_a_model",
                        "report_id": result.report_id,
                    }
                )
            )
            return EXIT_CODES[result.gate.status]
        if args.command == "zap-lab":
            result = run_zap_lab(
                Tool(path=str(args.binary), sha256=args.binary_sha256),
                args.java,
                args.output,
                args.mode,
            )
            print(
                json.dumps(
                    {
                        "status": result.gate.status,
                        "scope": "owned_local_lab",
                        "report_id": result.report_id,
                    }
                )
            )
            return EXIT_CODES[result.gate.status]
        if args.command == "verify-release":
            names = verify_provenance(
                args.dist,
                args.repo,
                args.gh,
                source_digest=args.source_digest,
                bundle=args.bundle,
            )
            print(json.dumps({"status": "verified", "artifacts": names, "scope": "provenance"}))
            return 0
        if args.command == "kubernetes":
            result = run_kubernetes(
                args.repo,
                Tool(path=str(args.binary), sha256=args.binary_sha256),
                args.output,
                args.timeout,
            )
            print(
                json.dumps(
                    {
                        "status": result.gate.status,
                        "scope": "static_manifests",
                        "report_id": result.report_id,
                    }
                )
            )
            return EXIT_CODES[result.gate.status]
        if args.command == "sbom":
            generate_sbom(
                args.repo,
                Tool(path=str(args.binary), sha256=args.binary_sha256),
                args.output,
                args.timeout,
            )
            print(json.dumps({"status": "completed", "scope": "inventory_only"}))
            return 0
        if args.command == "validate-policy":
            load_policy(args.input)
        elif args.command == "validate-report":
            Report.model_validate(read_json(args.input))
        elif args.command == "sarif":
            document = to_sarif(Report.model_validate(read_json(args.input)))
            write_atomic(args.output, json.dumps(document, indent=2) + "\n")
            print(json.dumps({"status": "exported", "scope": "findings_only"}))
            return 0
        elif args.command == "report":
            write_atomic(args.output, markdown(Report.model_validate(read_json(args.input))))
        else:
            if args.command == "scan":
                if not 0 < args.timeout <= 300:
                    raise ValueError("invalid_timeout")
                repo = args.repo.resolve(strict=True)
                if args.output.resolve().is_relative_to(repo):
                    raise ValueError("output_inside_repository")
                result = scan(
                    repo,
                    Toolchain.model_validate(read_json(args.toolchain)),
                    args.timeout,
                    policy_path=args.policy,
                    iac=args.iac,
                    container_image=args.container_image,
                )
                publish(result, args.output)
            elif args.command == "normalize":
                result = normalize(args.input)
                write_atomic(args.output, result.model_dump_json(indent=2) + "\n")
            else:
                result = Report.model_validate(read_json(args.report))
                result.gate = evaluate(result, load_policy(args.policy), datetime.now(UTC))
                write_atomic(args.output, result.model_dump_json(indent=2) + "\n")
            print(json.dumps({"status": result.gate.status, "report_id": result.report_id}))
            return EXIT_CODES[result.gate.status]
    except ProvenanceError as error:
        print(json.dumps({"status": "unverified", "code": str(error).split(":")[0]}))
        return 1
    except NoSupportedPackages:
        print(
            json.dumps(
                {
                    "status": "not_applicable",
                    "code": "no_supported_packages",
                    "scope": "inventory_only",
                }
            )
        )
        return 3
    except (OSError, ValueError, KeyError, TypeError, RecursionError, yaml.YAMLError):
        print(json.dumps({"status": "error", "code": "invalid_input"}))
        return 2
    print(json.dumps({"status": "valid", "scope": "contract_only"}))
    return 0
