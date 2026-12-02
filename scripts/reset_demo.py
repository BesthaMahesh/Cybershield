import asyncio
import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from backend.app.data_seed.seed import seed_data

async def main():
    print("[CyberShield] Resetting demo database to clean SOC dataset...")
    await seed_data(force=True)
    print("[CyberShield] Demo database reset complete: 10 incidents, 4 personas, 3 pending approvals.")

if __name__ == "__main__":
    asyncio.run(main())
