"""Small integration SDK. Trust and authorization are assigned by the server."""
import httpx
from app.security import local_url, new_id


class RuntimeClient:
    def __init__(self, *, base_url: str, agent_token: str, session_id: str):
        self.session_id = session_id
        self._http = httpx.Client(base_url=local_url(base_url), headers={"Authorization":f"Bearer {agent_token}"},
                                  timeout=20, trust_env=False, follow_redirects=False)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self._http.close()

    def _post(self, path, payload):
        response = self._http.post(path, json={"session_id":self.session_id, **payload})
        response.raise_for_status()
        return response.json()

    def call_tool(self, name, arguments, *, request_id=None):
        return self._post("/v1/tools/call", {"request_id":request_id or new_id(), "name":name, "arguments":arguments})

    def write_memory(self, key, value, *, request_id=None):
        return self._post("/v1/memory/write", {"request_id":request_id or new_id(), "key":key, "value":value})

    def read_memory(self, key, *, request_id=None):
        return self._post("/v1/memory/read", {"request_id":request_id or new_id(), "key":key})

    def observe(self, category, result, *, byte_count=0, observation_id=None, content_origin=None):
        """Report advisory metadata without changing the session's taint."""
        return self._post("/v1/runtime/observe", {"observation_id":observation_id or new_id(), "category":category,
                                                "result":result, "byte_count":byte_count, "content_origin":content_origin})

    def ingest(self, content: str, *, content_origin=None):
        """Submit actual context for server-side inspection before the integration uses it."""
        return self._post("/v1/runtime/ingest", {"content":content, "content_origin":content_origin})
