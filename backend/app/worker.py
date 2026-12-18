"""Celery application + tasks (production executor)."""
from __future__ import annotations

from celery import Celery

from .settings import settings

celery_app = Celery(
    "cybernexus",
    broker=settings.celery_broker_url or "redis://localhost:6379/0",
    backend=settings.celery_result_backend or "redis://localhost:6379/1",
)
celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_time_limit=3600,
    task_soft_time_limit=3300,
    broker_connection_retry_on_startup=True,
)


@celery_app.task(name="cybernexus.execute_scan", bind=True, max_retries=0)
def execute_scan(self, job_id: str) -> dict:
    from .runner import run_job

    return run_job(job_id)
