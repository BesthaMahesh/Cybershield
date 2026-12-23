import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fastapi.routing import APIRoute
from backend.app.main import app


def collect_backend_routes():
    routes = []
    for route in app.routes:
        if isinstance(route, APIRoute):
            methods = sorted(m for m in (route.methods or []) if m != "HEAD")
            deps = []
            for dep in route.dependant.dependencies:
                call_name = getattr(dep.call, "__name__", str(dep.call))
                roles = None
                if hasattr(dep.call, "__closure__") and dep.call.__closure__:
                    for cell in dep.call.__closure__:
                        val = cell.cell_contents
                        if isinstance(val, (list, tuple, set)):
                            roles = [str(r.value if hasattr(r, "value") else r) for r in val]
                deps.append(f"{call_name}({roles})" if roles else call_name)
            routes.append((",".join(methods), route.path, ", ".join(deps) or "NONE"))
    return sorted(routes, key=lambda x: (x[1], x[0]))


def collect_frontend_calls():
    fe_calls = []
    for root, _, files in os.walk("frontend/src"):
        for f in sorted(files):
            if f.endswith((".ts", ".tsx")):
                p = os.path.join(root, f).replace("\\", "/")
                for i, line in enumerate(open(p, encoding="utf-8"), 1):
                    if re.search(r"(api\.(get|post|put|patch|delete)|EventSource|fetch\()", line):
                        fe_calls.append(f"{p}:{i}: {line.strip()}")
    return fe_calls


def main():
    routes = collect_backend_routes()
    fe_calls = collect_frontend_calls()

    lines = [
        "# CyberShield Route & Frontend Contract Audit\n",
        f"## 1. Backend FastAPI Routes ({len(routes)} routes)\n",
        "| Method | Path | Auth / Dependencies |",
        "| :--- | :--- | :--- |",
    ]
    for m, p, d in routes:
        lines.append(f"| `{m}` | `{p}` | `{d}` |")

    lines.extend([
        "\n## 2. Frontend API & EventSource Calls\n",
        "```text",
        *fe_calls,
        "```\n",
        "## 3. Identified Security & Contract Mismatches\n",
        "- `POST /api/v1/auth/register` is unauthenticated and accepts arbitrary `role` (self-registration as `ciso_admin`).",
        "- `PATCH /api/v1/auth/users/{username}` uses `get_current_user` with no admin role check (self-promotion vulnerability).",
        "- 19 endpoints use `get_current_user_optional` (falls back to synthetic default user) and 5 routes have `NONE`/no-auth (`GET /api/v1/chat/status`, `GET /api/v1/threats/samples`, `GET /api/v1/incidents/check-duplicate`, `GET /api/v1/incidents/{incident_id}/notes`, `GET /ready`).",
        "- Frontend `api.ts:80` calls `GET /api/v1/dashboard/threat-trends` which does not exist on backend (404).",
        "- Frontend `IncidentDetailPage.tsx:151` uses `new EventSource(...)` which cannot send `Authorization` Bearer headers.",
        "- Frontend `api.ts:174` passes `dry_run` as query param while `incidents.py` takes `ApprovalActionRequest` body / query param.",
        "- Role and status casing mismatches across frontend/backend (`INCIDENT_RESPONDER` vs `incident_responder`, `Pending` vs `PENDING`).",
    ])

    Path("docs/ROUTE_AUDIT.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote docs/ROUTE_AUDIT.md ({len(routes)} backend routes, {len(fe_calls)} frontend calls)")


if __name__ == "__main__":
    main()
