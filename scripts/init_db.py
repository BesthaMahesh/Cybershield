import asyncio
from backend.app.core.database import engine, Base
import backend.app.models

async def init_tables():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    print("[CyberShield] All database tables initialized successfully.")

if __name__ == "__main__":
    asyncio.run(init_tables())

