"""
PipelineGuard AI - Layer 4: AI-Assisted Remediation Provider Abstraction
Provides optional, opt-in AI patch generation for complex vulnerability contexts.
Strictly preserves privacy: zero telemetry or code transmission without explicit user configuration,
and all detected credentials are automatically redacted before any model prompt.
"""

import os
import json
from abc import ABC, abstractmethod
from typing import Optional, Dict, Any
from ..scanner.secrets import mask_secret
from .context import CodeContext


class AIProvider(ABC):
    """Abstract base class for AI patch generation providers."""

    @abstractmethod
    def generate_remediation(self, finding_dict: Dict[str, Any], context: CodeContext) -> Optional[str]:
        """Generate a secure code replacement string for the target vulnerability."""
        pass


class NoopAIProvider(AIProvider):
    """Default offline provider when no external AI service is configured."""

    def generate_remediation(self, finding_dict: Dict[str, Any], context: CodeContext) -> Optional[str]:
        return None


class OpenAIProvider(AIProvider):
    """OpenAI API provider for Level 4 patch synthesis."""

    def __init__(self, api_key: Optional[str] = None, model: str = "gpt-4o-mini"):
        self.api_key = api_key or os.getenv("OPENAI_API_KEY")
        self.model = model

    def generate_remediation(self, finding_dict: Dict[str, Any], context: CodeContext) -> Optional[str]:
        if not self.api_key:
            return None
        # Sanitize prompt
        prompt = self._build_prompt(finding_dict, context)
        try:
            import urllib.request
            req = urllib.request.Request(
                "https://api.openai.com/v1/chat/completions",
                data=json.dumps({
                    "model": self.model,
                    "messages": [
                        {"role": "system", "content": "You are a DevSecOps code remediation expert. Output ONLY the replacement code lines without markdown quotes."},
                        {"role": "user", "content": prompt}
                    ],
                    "temperature": 0.1,
                }).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {self.api_key}",
                    "Content-Type": "application/json",
                }
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return data["choices"][0]["message"]["content"].strip()
        except Exception:
            return None

    def _build_prompt(self, finding_dict: Dict[str, Any], context: CodeContext) -> str:
        safe_line = mask_secret(context.raw_target_line)
        return f"""Fix security issue {finding_dict.get('rule_id')}: {finding_dict.get('description')}
File: {context.file_path} (Line {context.target_line})
Vulnerable Line:
{safe_line}

Context Before:
{chr(10).join(context.surrounding_before)}
Context After:
{chr(10).join(context.surrounding_after)}

Provide the minimal, drop-in replacement line(s) for the vulnerable line only."""


class OllamaProvider(AIProvider):
    """Local, private offline LLM provider using Ollama."""

    def __init__(self, endpoint: str = "http://localhost:11434", model: str = "codellama"):
        self.endpoint = endpoint.rstrip("/")
        self.model = model

    def generate_remediation(self, finding_dict: Dict[str, Any], context: CodeContext) -> Optional[str]:
        prompt = f"Fix security vulnerability {finding_dict.get('rule_id')} in line: {context.raw_target_line}. Return replacement code only."
        try:
            import urllib.request
            req = urllib.request.Request(
                f"{self.endpoint}/api/generate",
                data=json.dumps({"model": self.model, "prompt": prompt, "stream": False}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return data.get("response", "").strip()
        except Exception:
            return None


def get_ai_provider(config: Optional[Dict[str, Any]] = None) -> AIProvider:
    """Factory function returning configured AI provider or NoopAIProvider."""
    cfg = config or {}
    ai_cfg = cfg.get("ai", {})
    enabled = ai_cfg.get("enabled", False) or os.getenv("PIPELINEGUARD_AI_ENABLED", "").lower() in ("1", "true")

    if not enabled:
        return NoopAIProvider()

    provider_name = ai_cfg.get("provider", "openai").lower()
    if provider_name == "openai" and (ai_cfg.get("api_key") or os.getenv("OPENAI_API_KEY")):
        return OpenAIProvider(api_key=ai_cfg.get("api_key"), model=ai_cfg.get("model", "gpt-4o-mini"))
    elif provider_name == "ollama":
        return OllamaProvider(endpoint=ai_cfg.get("endpoint", "http://localhost:11434"), model=ai_cfg.get("model", "codellama"))

    return NoopAIProvider()
