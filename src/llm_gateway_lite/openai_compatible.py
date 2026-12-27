"""A :class:`~llm_gateway_lite.ProviderPort` for OpenAI-compatible HTTP APIs, stdlib only.

It posts to ``{base_url}/chat/completions`` without streaming. Redirects are refused so the API
key is never sent elsewhere, and a reply without token usage is an error, because counting it
as zero would bypass the monthly quota.
"""

from __future__ import annotations

import json
import urllib.request
from http.client import HTTPException
from typing import Any
from urllib.parse import urlsplit

from . import ChatRequest, ChatResponse, GatewayError

_LOOPBACK = frozenset({"127.0.0.1", "::1", "localhost"})


class ProviderError(Exception):
    """The upstream call failed. The message never holds the key or the reply body."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


class OpenAICompatibleProvider:
    """Forward chat requests to an OpenAI-compatible endpoint.

    Args:
        base_url: API root such as ``https://host/v1``; plain HTTP only on loopback.
        api_key: Sent as a bearer token.
        timeout: Socket timeout in seconds.
        max_tokens_field: Name of the output limit field; some models require
            ``max_completion_tokens``.
        max_response_bytes: Largest accepted reply.

    Raises:
        GatewayError: ``invalid_config`` for an unsafe URL or a malformed key.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        timeout: float = 30.0,
        max_tokens_field: str = "max_tokens",
        max_response_bytes: int = 10_485_760,
    ) -> None:
        parts = urlsplit(base_url)
        secure = parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in _LOOPBACK)
        if not secure or not parts.hostname:
            raise GatewayError("invalid_config", "base_url must be https, or http on loopback")
        # http.client would otherwise raise an error that quotes the whole header.
        if not api_key or any(not "!" <= char <= "~" for char in api_key):
            raise GatewayError("invalid_config", "api_key is empty or has invalid characters")
        self._url = f"{base_url.rstrip('/')}/chat/completions"
        self._api_key = api_key
        self._timeout = timeout
        self._max_tokens_field = max_tokens_field
        self._max_response_bytes = max_response_bytes
        self._opener = urllib.request.build_opener(_NoRedirect)

    def complete(self, req: ChatRequest) -> ChatResponse:
        """Send ``req`` upstream and return the first choice.

        Raises:
            ProviderError: on any network, HTTP or reply-shape failure.
        """
        payload = {
            "model": req.model,
            "messages": [{"role": m.role, "content": m.content} for m in req.messages],
            self._max_tokens_field: req.max_tokens,
        }
        request = urllib.request.Request(  # noqa: S310 - scheme checked in __init__
            self._url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self._api_key}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                raw = response.read(self._max_response_bytes + 1)
        except (OSError, HTTPException) as exc:
            status = getattr(exc, "code", type(exc).__name__)
            raise ProviderError(f"upstream request failed: {status}") from None
        if len(raw) > self._max_response_bytes:
            raise ProviderError("upstream reply is too large")
        try:
            body = json.loads(raw)
            choice = body["choices"][0]
            content = choice["message"]["content"]
            prompt = body["usage"]["prompt_tokens"]
            completion = body["usage"]["completion_tokens"]
            finish = choice.get("finish_reason") or "stop"
        except (ValueError, KeyError, IndexError, TypeError, AttributeError):
            raise ProviderError("upstream reply has an unexpected shape") from None
        if (
            not isinstance(content, str)
            or not isinstance(finish, str)
            or any(type(n) is not int or n < 0 for n in (prompt, completion))
        ):
            raise ProviderError("upstream reply has an unexpected shape")
        return ChatResponse(content, prompt, completion, finish)
