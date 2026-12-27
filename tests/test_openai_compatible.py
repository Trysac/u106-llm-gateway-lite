"""OpenAICompatibleProvider against a real HTTP server on the loopback interface."""

import io
import json
import threading
import traceback
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from llm_gateway_lite import ChatRequest, Gateway, GatewayError, KeyStore, Message
from llm_gateway_lite.openai_compatible import OpenAICompatibleProvider, ProviderError

API_KEY = "sk-test-not-real"
OK = {
    "choices": [{"message": {"role": "assistant", "content": "hola"}, "finish_reason": "length"}],
    "usage": {"prompt_tokens": 7, "completion_tokens": 3},
}
REQUEST = ChatRequest(model="m-1", messages=(Message("user", "hi"),), max_tokens=16)


class _Server(ThreadingHTTPServer):
    calls: list[tuple[str, str, dict[str, Any]]]
    reply: tuple[int, bytes, str | None]


class _Handler(BaseHTTPRequestHandler):
    server: _Server

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.calls.append((self.path, self.headers["Authorization"], json.loads(body)))
        status, payload, location = self.server.reply
        self.send_response(status)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture
def server() -> Iterator[_Server]:
    srv = _Server(("127.0.0.1", 0), _Handler)
    srv.calls = []
    srv.reply = (200, json.dumps(OK).encode(), None)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def _provider(server: _Server, **kwargs: Any) -> OpenAICompatibleProvider:
    url = f"http://127.0.0.1:{server.server_port}/v1"
    return OpenAICompatibleProvider(url, API_KEY, timeout=5, **kwargs)


def test_gateway_routes_a_chat_completion_over_http(server: _Server) -> None:
    keys = KeyStore()
    token, _ = keys.issue("t", models=["m-1"], rpm=5, monthly_tokens=100)
    gateway = Gateway(keys, {"m-": _provider(server)})
    body = json.dumps(
        {"model": "m-1", "messages": [{"role": "user", "content": "hi"}], "max_tokens": 16}
    ).encode()
    statuses: list[str] = []
    env = {
        "REQUEST_METHOD": "POST",
        "PATH_INFO": "/v1/chat/completions",
        "HTTP_AUTHORIZATION": f"Bearer {token}",
        "CONTENT_LENGTH": str(len(body)),
        "wsgi.input": io.BytesIO(body),
    }
    out = json.loads(b"".join(gateway(env, lambda status, headers: statuses.append(status))))
    assert statuses == ["200 OK"]
    assert out["choices"][0]["message"]["content"] == "hola"
    assert out["choices"][0]["finish_reason"] == "length"
    assert out["usage"]["total_tokens"] == 10
    path, auth, sent = server.calls[0]
    assert path == "/v1/chat/completions"
    assert auth == f"Bearer {API_KEY}"
    assert sent == {
        "model": "m-1",
        "messages": [{"role": "user", "content": "hi"}],
        "max_tokens": 16,
    }


def test_token_limit_field_is_configurable(server: _Server) -> None:
    _provider(server, max_tokens_field="max_completion_tokens").complete(REQUEST)
    assert server.calls[0][2]["max_completion_tokens"] == 16
    assert "max_tokens" not in server.calls[0][2]


@pytest.mark.parametrize(
    "reply",
    [
        (500, b"boom", None),
        (200, b"not json", None),
        (200, b'{"choices": []}', None),
        (200, json.dumps({"choices": OK["choices"]}).encode(), None),
        (307, b"", "/elsewhere"),
    ],
)
def test_bad_upstream_replies_fail_without_leaking_the_key(
    server: _Server, reply: tuple[int, bytes, str | None]
) -> None:
    server.reply = reply
    with pytest.raises(ProviderError) as caught:
        _provider(server).complete(REQUEST)
    assert API_KEY not in "".join(traceback.format_exception(caught.value))
    assert len(server.calls) == 1


def test_oversized_reply_is_refused(server: _Server) -> None:
    with pytest.raises(ProviderError):
        _provider(server, max_response_bytes=10).complete(REQUEST)


@pytest.mark.parametrize("url", ["http://example.com/v1", "file:///tmp/x", ""])
def test_unsafe_base_url_is_refused(url: str) -> None:
    with pytest.raises(GatewayError):
        OpenAICompatibleProvider(url, API_KEY)


def test_repr_hides_the_key() -> None:
    assert API_KEY not in repr(OpenAICompatibleProvider("https://api.example.com/v1", API_KEY))


@pytest.mark.parametrize(
    "key", ["sk-secret\n", "sk-secret\r\nX-Evil: 1", "sk-secret\x00", "sk-señal"]
)
def test_key_with_invalid_header_characters_is_refused_without_showing_it(key: str) -> None:
    with pytest.raises(GatewayError) as caught:
        OpenAICompatibleProvider("https://example.invalid/v1", key)
    assert caught.value.code == "invalid_config"
    assert "sk-" not in "".join(traceback.format_exception(caught.value))
