"""ScamShield ID — offline phishing/scam message analyzer."""

from .analyzer import AnalysisResult, Finding, analyze, extract_urls

__version__ = "0.1.0"
__all__ = ["AnalysisResult", "Finding", "analyze", "extract_urls", "__version__"]
