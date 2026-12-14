"""Exporta os schemas derivados dos modelos; CI verifica ausência de divergência."""

import json
from pathlib import Path

from security_pipeline.models import Policy, Report

ROOT = Path(__file__).resolve().parents[1]
for name, model in (("report", Report), ("policy", Policy)):
    schema = model.model_json_schema()
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    (ROOT / "schemas").mkdir(exist_ok=True)
    (ROOT / "schemas" / f"{name}.v1.schema.json").write_text(
        json.dumps(schema, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
