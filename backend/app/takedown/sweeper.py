"""The takedown sweeper: every SWEEP_SECONDS, process due reports in a worker thread on a fresh
session. Started from app.main's lifespan; tests set RUN_SWEEPER = False and call process_due."""

from __future__ import annotations

import asyncio
import logging

log = logging.getLogger(__name__)

RUN_SWEEPER = True
SWEEP_SECONDS = 60


def sweep_once() -> int:
    from app.db.session import SessionLocal
    from app.takedown.service import process_due

    with SessionLocal() as db:
        return process_due(db)


async def run_forever() -> None:
    while True:
        await asyncio.sleep(SWEEP_SECONDS)
        try:
            await asyncio.to_thread(sweep_once)
        except Exception:  # noqa: BLE001 - the loop must survive anything
            log.exception("Takedown sweep failed")


def start() -> asyncio.Task | None:
    from app.core.config import settings

    if not RUN_SWEEPER or not settings.takedown_enabled:
        return None
    return asyncio.create_task(run_forever())
