import json
import urllib.error
import urllib.request


class FortisError(RuntimeError):
    pass


def _request_json(url, payload=None, method="GET", timeout=60):
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"

    request = urllib.request.Request(
        url, data=data, headers=headers, method=method
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise FortisError(f"HTTP {exc.code}: {detail}") from exc
    except Exception as exc:
        raise FortisError(f"{type(exc).__name__}: {exc}") from exc


def health_check(base_url):
    try:
        with urllib.request.urlopen(
            f"{base_url.rstrip('/')}/health", timeout=10
        ) as response:
            return response.status == 200
    except Exception:
        return False


def create_engagement(base_url, client_name, engagement_name, timeout=60):
    body = _request_json(
        f"{base_url.rstrip('/')}/engagements",
        payload={
            "client_name": client_name,
            "engagement_name": engagement_name,
        },
        method="POST",
        timeout=timeout,
    )
    engagement_id = body.get("id")
    if not engagement_id:
        raise FortisError(f"No 'id' in engagement response: {body}")
    return engagement_id


class FortisClient:
    def __init__(self, base_url, engagement_id, role=None, timeout=300):
        self.base_url = base_url.rstrip("/")
        self.engagement_id = engagement_id
        self.role = role
        self.timeout = timeout

    def ask(self, message):
        payload = {
            "engagement_id": self.engagement_id,
            "message": message,
        }
        if self.role:
            payload["role"] = self.role

        body = _request_json(
            f"{self.base_url}/chat",
            payload=payload,
            method="POST",
            timeout=self.timeout,
        )
        reply = body.get("reply")
        if not isinstance(reply, str):
            raise FortisError(f"Unexpected response: {str(body)[:300]}")
        return reply