import json
from pathlib import Path
import re

from fastapi.routing import APIRoute
from backend.app.main import app


def _backend_route_set() -> set[tuple[str, str]]:
    routes: set[tuple[str, str]] = set()
    for r in app.routes:
        if isinstance(r, APIRoute):
            norm = re.sub(r"\{[^}]+\}", "{}", r.path)
            for m in r.methods or []:
                if m not in {"HEAD", "OPTIONS"}:
                    routes.add((m.upper(), norm))
    return routes


def test_p6_every_frontend_api_call_maps_to_real_backend_route():
    api_ts = Path("frontend/src/services/api.ts").read_text(encoding="utf-8")
    backend_routes = _backend_route_set()

    # Extract api.<method>('...') and api.<method>(`...`) calls
    pattern = re.compile(r"api\.(get|post|put|patch|delete)(?:<[^>]*>)?\(\s*['\"`]([^'\"`]+)['\"`]")
    matches = pattern.findall(api_ts)
    assert len(matches) >= 20, f"Too few frontend API calls detected ({len(matches)})"

    missing = []
    for method, raw_path in matches:
        clean = raw_path.split("?")[0]
        full = f"/api/v1{clean}" if not clean.startswith("/api/") else clean
        norm = re.sub(r"\$\{[^}]+\}", "{}", full)
        if (method.upper(), norm) not in backend_routes:
            missing.append(f"{method.upper()} {full}")

    assert missing == [], f"Frontend API calls missing matching FastAPI backend routes: {missing}"


def test_p6_generated_openapi_schema_and_types_exist_and_sync():
    gen_types = Path("frontend/src/types/openapi.generated.ts")
    schema_file = Path("docs/openapi.schema.json")
    assert gen_types.exists(), "Generated OpenAPI TypeScript file frontend/src/types/openapi.generated.ts missing!"
    assert schema_file.exists(), "Snapshot docs/openapi.schema.json missing!"

    current_schema = app.openapi()
    saved_schema = json.loads(schema_file.read_text(encoding="utf-8"))
    assert sorted(current_schema.get("paths", {}).keys()) == sorted(saved_schema.get("paths", {}).keys()), (
        "OpenAPI schema paths drifted from committed docs/openapi.schema.json!"
    )


def test_p6_error_formatter_handles_all_status_codes():
    api_ts = Path("frontend/src/services/api.ts").read_text(encoding="utf-8")
    for status_code in ["401", "403", "409", "422", "429"]:
        assert status_code in api_ts, f"Status code {status_code} UI error handler missing in api.ts"
    assert "You don't have permission" in api_ts
