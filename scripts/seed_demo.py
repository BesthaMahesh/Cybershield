import asyncio
import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from backend.app.data_seed.seed import seed_data

async def main():
    print("[CyberShield] Starting database seed...")
    await seed_data(force=True)
    print("[CyberShield] Successfully seeded incidents, telemetry events, users, and audit logs.")

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except RuntimeError as exc:
        print(f"[CyberShield] ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
