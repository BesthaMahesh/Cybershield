import asyncio
import sys
from pathlib import Path
from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).parent.parent))
load_dotenv()

from backend.app.core.database import Base, engine
from backend.app.data_seed.seed import seed_data


async def main():
    print("[CyberShield] Dropping and recreating tables for clean SOC reset...")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    await seed_data(force=True)
    await engine.dispose()
    print("[CyberShield] Database reset complete: 8 incidents, 4 RBAC users, 3 pending approvals.")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except RuntimeError as exc:
        print(f"[CyberShield] ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
