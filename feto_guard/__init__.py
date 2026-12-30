"""FETO-Guard — Bilingual (Arabic / English) AI Safety & PII Firewall."""

from .scanner import scan_text, Finding, ScanResult

__all__ = ["scan_text", "Finding", "ScanResult"]
__version__ = "1.0.0"
