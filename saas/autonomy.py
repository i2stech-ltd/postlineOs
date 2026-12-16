from __future__ import annotations

import json
import time
from contextlib import closing
from uuid import uuid4

from .app import _run_workflow_action
from .config import Settings
from .db import Database, record_audit


class _RequestShim:
    def __init__(self, settings: Settings, db: Database):
        self.app = type("App", (), {"state": type("State", (), {"settings": settings, "db": db})()})()


def run_due_workflows(settings: Settings | None = None, *, limit: int = 50) -> list[dict[str, object]]:
    settings = settings or Settings.from_env()
    db = Database(settings.db_path)
    db.initialize()
    shim = _RequestShim(settings, db)
    now = int(time.time())
    results = []
    with closing(db.connect()) as connection:
        rows = connection.execute(
            "SELECT * FROM workflows WHERE enabled=1 AND next_run_at IS NOT NULL AND next_run_at <= ? ORDER BY next_run_at ASC LIMIT ?",
            (now, limit),
        ).fetchall()
    for row in rows:
        action = str(row["action"])
        tenant_id = str(row["tenant_id"])
        payload = json.loads(row["payload"])
        status = "completed"
        try:
            result = _run_workflow_action(shim, tenant_id, action, payload)  # type: ignore[arg-type]
        except Exception as exc:  # noqa: BLE001
            status = "failed"
            result = {"error": str(exc)[:500]}
        run_id = str(uuid4())
        schedule = int(row["schedule_seconds"] or 0)
        next_run = now + schedule if schedule > 0 else None
        with db.transaction() as connection:
            connection.execute(
                "INSERT INTO workflow_runs (id, workflow_id, tenant_id, status, result, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (run_id, row["id"], tenant_id, status, json.dumps(result, separators=(",", ":"), ensure_ascii=False), now),
            )
            connection.execute(
                "UPDATE workflows SET last_run_at=?, next_run_at=?, updated_at=? WHERE id=? AND tenant_id=?",
                (now, next_run, now, row["id"], tenant_id),
            )
            record_audit(connection, tenant_id, "workflow", "workflow.run", "workflow", str(row["id"]), {"status": status, "action": action}, now)
        results.append({"workflow_id": row["id"], "status": status})
    return results


def main() -> int:
    results = run_due_workflows()
    print(json.dumps({"ran": len(results), "results": results}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
