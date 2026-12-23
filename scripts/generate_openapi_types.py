"""Export FastAPI OpenAPI schema and deterministically generate TypeScript contract types."""
import json
import os
from pathlib import Path
import sys
from typing import Any, Dict

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("JWT_SECRET", "openapi-schema-export-placeholder-32chars!")
os.environ.setdefault("MCP_TOKEN_SECRET", "openapi-mcp-secret-placeholder-32chars!")

from backend.app.main import app


def _schema_to_ts(schema: Any) -> str:
    if not isinstance(schema, dict):
        return "unknown"
    if "$ref" in schema:
        ref_name = schema["$ref"].split("/")[-1]
        return f'components["schemas"]["{ref_name}"]'
    if "enum" in schema:
        return " | ".join(json.dumps(v) for v in schema["enum"])
    if "anyOf" in schema:
        return " | ".join(_schema_to_ts(sub) for sub in schema["anyOf"])
    if "oneOf" in schema:
        return " | ".join(_schema_to_ts(sub) for sub in schema["oneOf"])
    if "allOf" in schema:
        return " & ".join(_schema_to_ts(sub) for sub in schema["allOf"])

    t = schema.get("type")
    if t == "null":
        return "null"
    if t == "string":
        return "string"
    if t in ("integer", "number"):
        return "number"
    if t == "boolean":
        return "boolean"
    if t == "array":
        item_ts = _schema_to_ts(schema.get("items", {}))
        return f"Array<{item_ts}>"
    if t == "object" or "properties" in schema:
        props = schema.get("properties")
        if not props:
            addl = schema.get("additionalProperties")
            if isinstance(addl, dict):
                return f"Record<string, {_schema_to_ts(addl)}>"
            return "Record<string, unknown>"
        required = set(schema.get("required") or [])
        lines = []
        for pname, pschema in sorted(props.items()):
            opt = "" if pname in required else "?"
            safe_key = f'"{pname}"' if not pname.isidentifier() else pname
            lines.append(f"      {safe_key}{opt}: {_schema_to_ts(pschema)};")
        return "{\n" + "\n".join(lines) + "\n    }"
    return "unknown"


def render_typescript(openapi: Dict[str, Any]) -> str:
    schemas = openapi.get("components", {}).get("schemas", {})
    paths = openapi.get("paths", {})

    out = [
        "/* eslint-disable */",
        "// AUTO-GENERATED FROM FASTAPI OPENAPI SCHEMA. DO NOT EDIT MANUALLY.",
        "// Regenerate with: python scripts/generate_openapi_types.py",
        "",
        "export interface components {",
        "  schemas: {",
    ]
    for name in sorted(schemas.keys()):
        ts_type = _schema_to_ts(schemas[name])
        out.append(f'    "{name}": {ts_type};')
    out.append("  };")
    out.append("}")
    out.append("")
    out.append("export interface paths {")
    for p in sorted(paths.keys()):
        methods = paths[p]
        out.append(f'  "{p}": {{')
        for m in sorted(methods.keys()):
            if m.lower() in {"get", "post", "put", "patch", "delete"}:
                op = methods[m]
                op_id = op.get("operationId", "")
                out.append(f'    {m.lower()}: {{ operationId: "{op_id}" }};')
        out.append("  };")
    out.append("}")
    out.append("")
    out.append("export type Schema<K extends keyof components['schemas']> = components['schemas'][K];")
    out.append("export type ApiPath = keyof paths;")
    out.append("")
    return "\n".join(out)


def main() -> None:
    schema_path = Path("docs/openapi.schema.json")
    schema = app.openapi()
    with schema_path.open("w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(schema, indent=2, sort_keys=True) + "\n")

    out_ts = Path("frontend/src/types/openapi.generated.ts")
    with out_ts.open("w", encoding="utf-8", newline="\n") as f:
        f.write(render_typescript(schema))
    print(f"Generated {schema_path} ({len(schema.get('paths', {}))} paths) and {out_ts} ({len(schema.get('components', {}).get('schemas', {}))} schemas)")


if __name__ == "__main__":
    main()
