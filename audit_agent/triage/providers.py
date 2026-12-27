"""LLM providers for triage.

A model is chosen with a "provider:model" string:

  groq:openai/gpt-oss-120b          (default; a bare model name also means Groq)
  openai:<model>                    needs OPENAI_API_KEY
  gemini:<model>                    needs GEMINI_API_KEY (Google AI Studio)
  openrouter:<vendor/model>         needs OPENROUTER_API_KEY (many models, one key)
  ollama:<model>                    local model via Ollama, no key, no rate limits
  custom:<model>                    any OpenAI-compatible server: set AUDIT_BASE_URL
                                    (and AUDIT_API_KEY if it needs one)

Groq uses its own SDK; every other provider is reached through the OpenAI
SDK, since they all expose an OpenAI-compatible chat API. Model names
change often, so there is no default for the other providers: pass the
exact model name from the provider's model list.
"""
import os
from dataclasses import dataclass

import groq

try:
    import openai
except ImportError:  # only needed for non-Groq providers
    openai = None

DEFAULT_PROVIDER = "groq"


@dataclass(frozen=True)
class Provider:
    name: str
    base_url: str | None
    key_env: str | None
    key_page: str


PROVIDERS: dict[str, Provider] = {
    "groq": Provider("groq", None, "GROQ_API_KEY", "console.groq.com"),
    "openai": Provider("openai", "https://api.openai.com/v1", "OPENAI_API_KEY", "platform.openai.com/api-keys"),
    "gemini": Provider("gemini", "https://generativelanguage.googleapis.com/v1beta/openai/", "GEMINI_API_KEY",
                       "aistudio.google.com/apikey"),
    "openrouter": Provider("openrouter", "https://openrouter.ai/api/v1", "OPENROUTER_API_KEY", "openrouter.ai/keys"),
    "ollama": Provider("ollama", "http://localhost:11434/v1", None, "ollama.com (runs locally, no key)"),
    "custom": Provider("custom", None, "AUDIT_API_KEY", "your server's documentation"),
}


def parse_model(spec: str) -> tuple[str, str]:
    """'gemini:gemini-2.5-flash' -> ('gemini', 'gemini-2.5-flash').
    Only a known provider name before the first colon counts as a prefix,
    so Ollama tags like 'ollama:llama3.1:8b' and bare Groq names work."""
    spec = (spec or "").strip()
    prefix, sep, rest = spec.partition(":")
    if sep and prefix.lower() in PROVIDERS and rest:
        return prefix.lower(), rest
    return DEFAULT_PROVIDER, spec


def missing_key(spec: str) -> str | None:
    """A human-readable problem if the provider can't be used, else None."""
    provider, _ = parse_model(spec)
    p = PROVIDERS[provider]
    if provider == "custom" and not os.environ.get("AUDIT_BASE_URL"):
        return "Provider 'custom' needs AUDIT_BASE_URL in .env."
    if provider != "groq" and openai is None:
        return f"Provider '{provider}' needs the openai package: pip install -r requirements-web.txt"
    if p.key_env and provider != "custom" and not os.environ.get(p.key_env):
        return f"No {p.key_env} found. Add it to your .env file (get one at {p.key_page})."
    return None


def make_client(spec: str):
    provider, _ = parse_model(spec)
    p = PROVIDERS[provider]
    if provider == "groq":
        return groq.Groq(api_key=os.environ.get("GROQ_API_KEY"))
    if openai is None:
        raise RuntimeError(missing_key(spec))
    base_url = os.environ.get("AUDIT_BASE_URL") if provider == "custom" else p.base_url
    key = os.environ.get(p.key_env or "", "") or "not-needed"   # Ollama/custom may need no key
    return openai.OpenAI(api_key=key, base_url=base_url, timeout=180)


# Exception classes from both SDKs, so the retry/fallback logic works for any provider.
def _both(name: str) -> tuple[type, ...]:
    classes = [getattr(groq, name)]
    if openai is not None:
        classes.append(getattr(openai, name))
    return tuple(classes)


RateLimitError = _both("RateLimitError")
BadRequestError = _both("BadRequestError")
APIStatusError = _both("APIStatusError")
APIConnectionError = _both("APIConnectionError")
