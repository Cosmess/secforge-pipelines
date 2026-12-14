"""CLI inicial: valida somente contratos JSON, sem executar scanners."""

import argparse
import json
from pathlib import Path

from pydantic import ValidationError

from security_pipeline.models import Policy, Report

MAX_INPUT_BYTES = 2 * 1024 * 1024


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SecForge M0 — validação estrutural de contratos")
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("validate-report", "validate-policy"):
        child = sub.add_parser(command, help="Valida contrato JSON v1; não avalia o gate")
        child.add_argument("--input", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        with args.input.open("rb") as stream:
            raw = stream.read(MAX_INPUT_BYTES + 1)
        if len(raw) > MAX_INPUT_BYTES:
            raise ValueError("limite de entrada excedido")
        model = Report if args.command == "validate-report" else Policy
        model.model_validate_json(raw)
    except (OSError, ValueError, ValidationError):
        print(json.dumps({"status": "error", "code": "invalid_input"}))
        return 2
    print(json.dumps({"status": "valid", "scope": "contract_only"}))
    return 0
