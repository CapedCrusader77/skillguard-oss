"""Claude, through Anthropic's SDK: ``pip install 'skillguard-oss[claude]'``."""

import os

from skillguard.analysis.llm_providers.base_provider import ALLOWED_VERDICTS, BaseProvider, parse_assessment

# Looked up when needed, because a model name written here would go stale.
DEFAULT_FAMILY = "-opus-"

_REPLY = {
    "type": "object",
    "properties": {
        "assessment": {"type": "array", "items": {"type": "string"}},
        "trust_impact": {"type": "integer"},
        "verdict": {"type": "string", "enum": list(ALLOWED_VERDICTS)},
    },
    "required": ["assessment", "trust_impact", "verdict"],
    "additionalProperties": False,
}


class ClaudeProvider(BaseProvider):
    def analyze(self, claimed_purpose: str, observed_capabilities: dict) -> dict:
        try:
            import anthropic
        except ImportError:
            raise RuntimeError("Claude needs the Anthropic SDK: pip install 'skillguard-oss[claude]'") from None

        model = os.environ.get("ANTHROPIC_MODEL", "")
        options: dict = {"output_config": {"format": {"type": "json_schema", "schema": _REPLY}}}
        try:
            client = anthropic.Anthropic(timeout=120.0)
            if not model:
                # The list starts with the newest model.
                model = next((item.id for item in client.models.list() if DEFAULT_FAMILY in item.id), "")
                if not model:
                    raise RuntimeError("Claude offers no default model to this account. Set ANTHROPIC_MODEL.")
                # Descriptions of malicious tools can trip a safety check. The
                # API then answers with the model it recommends instead of
                # refusing. A model chosen by the user may not support this.
                options |= {"betas": ["server-side-fallback-2026-07-01"], "fallbacks": "default"}
                options["output_config"]["effort"] = "medium"
            response = client.beta.messages.create(
                model=model,
                max_tokens=16000,
                messages=[{"role": "user", "content": self.make_prompt(claimed_purpose, observed_capabilities)}],
                **options,
            )
        except anthropic.AuthenticationError as error:
            raise RuntimeError("Claude did not accept the credentials. Check ANTHROPIC_API_KEY.") from error
        except anthropic.NotFoundError as error:
            raise RuntimeError(f"Claude has no model '{model}'. Check ANTHROPIC_MODEL.") from error
        except anthropic.RateLimitError as error:
            raise RuntimeError("Claude's rate limit is reached. Try again later.") from error
        except anthropic.APIStatusError as error:
            raise RuntimeError(f"Claude API call failed with status {error.status_code}: {error.message}") from error
        except anthropic.APIConnectionError as error:
            raise RuntimeError(f"Failed to communicate with the Claude API: {error}") from error
        except anthropic.AnthropicError as error:
            raise RuntimeError(f"Claude is not set up: {error}") from error

        if response.stop_reason != "end_turn":
            raise RuntimeError(f"Claude gave no usable answer ({response.stop_reason})")
        text = next((block.text for block in reversed(response.content) if block.type == "text"), "")
        return parse_assessment(text)
