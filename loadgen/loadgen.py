"""Steady background traffic so metrics and logs always have data."""

import asyncio
import os
import random

import httpx

TARGET = os.getenv("TARGET", "http://frontend:8000/api/home")
RPS = float(os.getenv("RPS", "5"))


async def main() -> None:
    async with httpx.AsyncClient(timeout=10) as c:
        while True:
            asyncio.create_task(hit(c))
            await asyncio.sleep(random.expovariate(RPS))


async def hit(c: httpx.AsyncClient) -> None:
    try:
        await c.get(TARGET)
    except httpx.HTTPError:
        pass


if __name__ == "__main__":
    asyncio.run(main())
