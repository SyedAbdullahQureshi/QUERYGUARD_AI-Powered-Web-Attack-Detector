from __future__ import annotations

from flask import Flask, g, jsonify

from queryguard.input_interceptor import install_interceptor


def _build_app() -> Flask:
    app = Flask(__name__)
    install_interceptor(app)

    @app.route("/echo", methods=["GET", "POST"])
    def echo():
        return jsonify(g.request_payload)

    return app


def test_interceptor_extracts_query_and_headers() -> None:
    app = _build_app()
    client = app.test_client()

    response = client.get("/echo?user=alice", headers={"User-Agent": "pytest-agent"})
    payload = response.get_json()

    assert response.status_code == 200
    assert payload["method"] == "GET"
    assert payload["params"]["user"] == "alice"
    assert payload["headers"]["user-agent"] == "pytest-agent"
    assert payload["ip"]
    assert payload["timestamp"]


def test_interceptor_extracts_json_body() -> None:
    app = _build_app()
    client = app.test_client()

    response = client.post("/echo", json={"search": "laptop"})
    payload = response.get_json()

    assert response.status_code == 200
    assert payload["body"] == {"search": "laptop"}


def test_interceptor_handles_binary_body() -> None:
    app = _build_app()
    client = app.test_client()

    response = client.post(
        "/echo",
        data=b"\xff\xfe\xfa\x00",
        headers={"Content-Type": "application/octet-stream"},
    )
    payload = response.get_json()

    assert response.status_code == 200
    assert isinstance(payload["body"], str)
    assert payload["body"] == "fffefa00"
