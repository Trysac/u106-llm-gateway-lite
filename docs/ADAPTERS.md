# Provider Adapters

`trysac-llm-gateway-lite` connects to LLM backends via the `ProviderPort` protocol:

```python
class ProviderPort(Protocol):
    def complete(self, req: ChatRequest) -> ChatResponse: ...
```

## OpenAI-compatible endpoints (included)

```python
import os

from llm_gateway_lite import Gateway, KeyStore
from llm_gateway_lite.openai_compatible import OpenAICompatibleProvider

provider = OpenAICompatibleProvider("https://api.openai.com/v1", os.environ["OPENAI_API_KEY"])
gateway = Gateway(KeyStore(), {"gpt-": provider})
```

It is tested against a local HTTP server that imitates the request and reply shapes, not against
any vendor. It does not stream, retry or forward other parameters (temperature, tools). A reply
without `usage` token counts is rejected. Pass `max_tokens_field="max_completion_tokens"` for
models that require it.

## Other APIs (not included)

There is no adapter for APIs with a different shape (for example Anthropic Messages or the Gemini
native API). Implement `complete(req)`: translate `req` into the vendor request, then return
`ChatResponse(content, prompt_tokens, completion_tokens, finish_reason)`. Raise on failure; the
gateway answers 502 without echoing the exception.
