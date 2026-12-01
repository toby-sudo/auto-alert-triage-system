
from typing import Any

import httpx

OLLAMA_BASE_URL = "http://localhost:11434"
DEFAULT_MODEL = "qwen2.5:1.5b"


class OllamaClient:
    """Asynchronous client for the local Ollama API."""

    def __init__(
        self,
        base_url: str = OLLAMA_BASE_URL,
        model: str = DEFAULT_MODEL,
        timeout: float = 120.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout

    async def is_available(self) -> bool:
        """Check whether the Ollama service is responding."""

        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                response = await client.get(
                    f"{self.base_url}/api/tags"
                )
                response.raise_for_status()
                return True

        except (httpx.HTTPError, OSError):
            return False

    async def generate(
        self,
        prompt: str,
        system_prompt: str | None = None,
        json_mode: bool = False,
    ) -> dict[str, Any]:
        """Generate a response using the configured local model."""

        if not prompt.strip():
            raise ValueError("Prompt cannot be empty.")

        payload: dict[str, Any] = {
            "model": self.model,
            "prompt": prompt,
            "stream": False,
            "options": {
                "temperature": 0.2,
            },
        }

        if system_prompt:
            payload["system"] = system_prompt

        if json_mode:
            payload["format"] = "json"

        try:
            async with httpx.AsyncClient(
                timeout=self.timeout
            ) as client:
                response = await client.post(
                    f"{self.base_url}/api/generate",
                    json=payload,
                )

                response.raise_for_status()
                result = response.json()

        except httpx.TimeoutException as exc:
            raise RuntimeError(
                "Ollama request timed out."
            ) from exc

        except httpx.HTTPError as exc:
            raise RuntimeError(
                f"Ollama API request failed: {exc}"
            ) from exc

        generated_text = result.get("response")

        if (
            not isinstance(generated_text, str)
            or not generated_text.strip()
        ):
            raise RuntimeError(
                "Ollama returned an empty or invalid response."
            )

        return {
            "model": result.get("model", self.model),
            "response": generated_text.strip(),
            "done": result.get("done", False),
        }


ollama_client = OllamaClient()
