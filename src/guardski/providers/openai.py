from __future__ import annotations

import hashlib
import json
import os
import urllib.error
import urllib.request

from . import (
    GenerationRequest,
    GenerationResult,
    ModelError,
    ModelTimeout,
    prompt_sha256,
    render_prompt,
)

API_KEY_ENV = ("GUARDSKI_MODEL_API_KEY", "OPENAI_API_KEY")


def api_key(env=None) -> str | None:
    """A key comes from the environment, never from config or logs (SPEC §4.2)."""
    environment = env if env is not None else os.environ
    for name in API_KEY_ENV:
        value = environment.get(name)
        if value:
            return value
    return None


class OpenAIProvider:
    """One OpenAI-compatible HTTP client; the endpoint URL points anywhere (SPEC §4.2)."""

    name = "openai"

    def __init__(self, model, env=None) -> None:
        self.model = model
        self.url = model.endpoint.rstrip("/") + "/chat/completions"
        self._key = api_key(env)

    def _headers(self) -> dict:
        headers = {"Content-Type": "application/json"}
        if self._key:
            headers["Authorization"] = f"Bearer {self._key}"
        return headers

    def _response_format(self, request: GenerationRequest) -> dict:
        """Forward the real schema/grammar instead of asking for bare JSON (§4.2.2)."""
        if request.structured_output == "grammar" and request.grammar:
            return {"grammar": request.grammar}
        if request.structured_output in ("json_schema", "grammar"):
            return {
                "response_format": {
                    "type": "json_schema",
                    "json_schema": {
                        "name": "guardski_response",
                        "schema": request.schema,
                        "strict": True,
                    },
                }
            }
        return {}

    def generate(self, request: GenerationRequest) -> GenerationResult:
        estimated = len(render_prompt(request)) // 3
        if estimated > request.input_token_budget:
            raise ModelError(
                f"prompt is ~{estimated} tokens, over the {request.input_token_budget} budget",
                error_kind="context_overflow",
            )
        messages = [{"role": "system", "content": request.system}]
        messages += [{"role": m.role, "content": m.content} for m in request.messages]
        body = {
            "model": self.model.model_id,
            "messages": messages,
            "temperature": request.temperature,
            "max_tokens": request.max_tokens,
        }
        body.update(self._response_format(request))
        data = json.dumps(body).encode()
        http_request = urllib.request.Request(self.url, data=data, headers=self._headers())
        try:
            with urllib.request.urlopen(http_request, timeout=request.timeout_seconds) as response:
                payload = json.loads(response.read().decode())
        except TimeoutError as exc:
            raise ModelTimeout() from exc
        except urllib.error.HTTPError as exc:
            raise ModelError(f"model endpoint returned HTTP {exc.code}", error_kind="http") from exc
        except (urllib.error.URLError, OSError) as exc:
            raise ModelError(f"model endpoint unreachable: {exc}", error_kind="network") from exc
        try:
            raw = payload["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ModelError(
                "model endpoint returned no completion", error_kind="invalid_response"
            ) from exc
        try:
            content = json.loads(raw)
        except (ValueError, TypeError) as exc:
            raise ModelError("model did not return JSON", error_kind="invalid_json") from exc
        if not isinstance(content, dict):
            raise ModelError("model returned non-object JSON", error_kind="invalid_json")
        return GenerationResult(
            content=content,
            model_id=payload.get("model", self.model.model_id),
            prompt_sha256=prompt_sha256(request),
            raw_sha256=hashlib.sha256(raw.encode()).hexdigest(),
            usage=payload.get("usage", {}),
            latency_ms=int(payload.get("latency_ms", 0)),
            finish_reason=payload["choices"][0].get("finish_reason", "stop"),
        )
