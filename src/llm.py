"""Multi-provider LLM factory with strict JSON extraction, retry, and safe fallbacks."""

from __future__ import annotations

import json
import re
from typing import TypeVar

from pydantic import BaseModel, ValidationError

from src.config import Provider, RuntimeConfig

T = TypeVar("T", bound=BaseModel)


def build_chat_model(config: RuntimeConfig):
    """Instantiate a LangChain chat model for the selected provider."""
    if config.provider == Provider.OLLAMA:
        from langchain_ollama import ChatOllama

        return ChatOllama(
            model=config.model,
            base_url=config.ollama_base_url,
            temperature=config.temperature,
            num_predict=config.num_predict,
            num_ctx=config.num_ctx,
            repeat_penalty=1.1,
            format="json",
        )

    if config.provider == Provider.GROQ:
        if not config.api_key:
            raise ValueError("GROQ_API_KEY is required when using the Groq provider.")
        from langchain_groq import ChatGroq

        return ChatGroq(
            model=config.model,
            api_key=config.api_key,
            temperature=config.temperature,
            max_tokens=config.num_predict,
        )

    if config.provider == Provider.GEMINI:
        if not config.api_key:
            raise ValueError("GOOGLE_API_KEY is required when using the Gemini provider.")
        from langchain_google_genai import ChatGoogleGenerativeAI

        return ChatGoogleGenerativeAI(
            model=config.model,
            google_api_key=config.api_key,
            temperature=config.temperature,
            max_output_tokens=config.num_predict,
        )

    if config.provider == Provider.OPENROUTER:
        if not config.api_key:
            raise ValueError("OPENROUTER_API_KEY is required when using the OpenRouter provider.")
        from langchain_openai import ChatOpenAI

        return ChatOpenAI(
            model=config.model,
            api_key=config.api_key,
            base_url="https://openrouter.ai/api/v1",
            temperature=config.temperature,
            max_tokens=config.num_predict,
        )

    raise ValueError(f"Unsupported live provider: {config.provider}")


def _extract_json_object(raw: str) -> dict:
    """Extract the first valid JSON object from an LLM response string."""
    text = raw.strip()
    # Strip markdown code fences if present
    fence_match = re.search(r"```(?:json)?\s*([\s\S]*?)```", text, flags=re.IGNORECASE)
    if fence_match:
        text = fence_match.group(1).strip()

    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        candidate = text[start : end + 1]
        parsed = json.loads(candidate)
        if isinstance(parsed, dict):
            return parsed

    raise ValueError(f"No valid JSON object found in model response: {raw[:200]!r}")


def invoke_structured(
    llm,
    prompt: str,
    schema: type[T],
    fallback_factory,
    retries: int = 1,
) -> tuple[T, bool]:
    """Call the LLM and validate against a Pydantic schema.

    Returns `(model_instance, used_fallback)`.
    """
    schema_hint = json.dumps(schema.model_json_schema(), indent=0)
    full_prompt = (
        f"{prompt}\n\n"
        "Respond with ONLY a single valid JSON object matching this JSON Schema. "
        "Do not include markdown, prose, or code fences.\n"
        f"Schema: {schema_hint}"
    )

    last_error: Exception | None = None
    for attempt in range(retries + 1):
        try:
            call_prompt = full_prompt
            if attempt > 0 and last_error is not None:
                call_prompt += (
                    f"\n\nPrevious output was invalid ({last_error}). "
                    "Fix the JSON strictly so every required field is present."
                )
            response = llm.invoke(call_prompt)
            content = response.content if hasattr(response, "content") else str(response)
            if isinstance(content, list):
                content = "".join(
                    part.get("text", "") if isinstance(part, dict) else str(part)
                    for part in content
                )
            data = _extract_json_object(str(content))
            return schema.model_validate(data), False
        except (ValueError, json.JSONDecodeError, ValidationError, Exception) as exc:
            last_error = exc

    return fallback_factory(str(last_error) if last_error else "unknown error"), True
