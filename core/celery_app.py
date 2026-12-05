import os
from celery import Celery

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")

app = Celery(
    "autohunt",
    broker=REDIS_URL,
    backend=REDIS_URL,
    include=[
        "modules.recon.subdomain",
        "modules.recon.http_probe",
        "modules.recon.github_recon",
        "modules.recon.js_analysis",
        "modules.fingerprint.tech_detect",
        "modules.fingerprint.waf_detect",
        "modules.scanner.nuclei_runner",
        "modules.scanner.dalfox_runner",
        "modules.scanner.sqlmap_runner",
        "modules.scanner.ssrf_check",
        "modules.scanner.takeover_check",
    ],
)

app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    task_track_started=True,
    worker_prefetch_multiplier=1,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    result_expires=86400,
)
