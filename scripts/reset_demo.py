import asyncio
import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from backend.app.data_seed.seed import seed_data

async def main():
    print("[CyberShield] Resetting database to clean SOC dataset...")
    await seed_data(force=True)
    print("[CyberShield] Database reset complete: 8 incidents, 4 RBAC users, 3 pending approvals.")

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except RuntimeError as exc:
        print(f"[CyberShield] ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
