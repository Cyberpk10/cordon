"""Detonation: see what a URL or attachment actually does, in isolation, before the user does.

- URLs go to hosted scanners (urlscan.py, virustotal.py): scanning runs on the provider's
  infrastructure, never on Cordon's.
- Attachments get a VirusTotal hash lookup (never an upload) and static analysis in an isolated,
  network-less, resource-limited subprocess (static_worker.py, launched by sandbox.py). Nothing
  is executed.
- service.py caches results per account (DetonationResult), runs scanner calls in background
  jobs after a case is saved, and folds findings into the case (app.indicators.detonation).

Kept import-free on purpose: static_worker.py runs as a standalone stdlib-only script.
"""
