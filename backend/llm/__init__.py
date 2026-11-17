"""Low-confidence LLM review.

The native engines remain the detectors.  Only events explicitly routed to
``llm_review`` enter this package.  ``client.py`` talks to an optional
OpenAI-compatible endpoint; ``worker.py`` stores the verdict without creating or
executing a policy.
"""

from backend.llm.client import LLMClient, LLMError, LLMNotConfigured

__all__ = ["LLMClient", "LLMError", "LLMNotConfigured"]
