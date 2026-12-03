"""Render the scanner's atomic lifecycle checkpoints in the batch terminal."""
from datetime import datetime, timezone
import json
from pathlib import Path
import time


class LiveProgress:
    def __init__(self, output, stream):
        self.path = Path(output) / "lifecycle.json"
        self.stream = stream
        self.last_key = None
        self.last_print = 0

    def refresh(self):
        try:
            data = json.loads(self.path.read_text())
        except (OSError, ValueError):
            return
        stage = data.get("stage", "preparing")
        key = tuple(data.get(name) for name in ("stage", "completed", "total", "active"))
        now = time.monotonic()
        if key == self.last_key and now - self.last_print < 5:
            return
        self.last_key, self.last_print = key, now
        completed, total = data.get("completed", 0), data.get("total")
        count = f" {completed}/{total} ({completed * 100 // total}%)" if total else ""
        if stage in ("inventory", "segmentation"):
            count += f" VLAN workers; {data.get('active', 0)} active"
        available = data.get("memory", {}).get("available_mib")
        ram = f" | RAM available {available / 1024:.1f} GiB" if available is not None else ""
        elapsed = data.get("stage_elapsed_seconds", 0)
        try:
            updated = datetime.fromisoformat(data["updated_at"])
            elapsed += max(0, (datetime.now(timezone.utc) - updated).total_seconds())
        except (KeyError, ValueError, TypeError):
            pass
        print(f"  [progress] {stage.replace('_', ' ')}{count} | {elapsed:.0f}s{ram}",
              file=self.stream, flush=True)
