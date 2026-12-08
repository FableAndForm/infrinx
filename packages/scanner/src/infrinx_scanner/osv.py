"""Small, testable client for the OSV batch query API."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from json import JSONDecodeError, dumps, loads
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_BATCH_SIZE = 1_000


class OsvError(RuntimeError):
    """Base class for OSV intelligence retrieval failures."""


class OsvRateLimitError(OsvError):
    """The OSV service rejected a request because of rate limiting."""


class OsvResponseError(OsvError):
    """The OSV service returned an unusable response."""


HttpPost = Callable[[str, bytes, Mapping[str, str], float], bytes]
HttpGet = Callable[[str, Mapping[str, str], float], bytes]


def _post_json(url: str, body: bytes, headers: Mapping[str, str], timeout: float) -> bytes:
    """POST JSON using the standard library without logging request data."""

    request = Request(url, data=body, headers=dict(headers), method="POST")
    with urlopen(request, timeout=timeout) as response:
        return response.read()


def _get_json(url: str, headers: Mapping[str, str], timeout: float) -> bytes:
    """GET JSON using the standard library without logging request data."""

    request = Request(url, headers=dict(headers), method="GET")
    with urlopen(request, timeout=timeout) as response:
        return response.read()


@dataclass(frozen=True)
class OsvClient:
    """OSV batch API client with explicit timeout and injectable transport."""

    timeout: float = 10.0
    endpoint: str = OSV_BATCH_URL
    post: HttpPost = _post_json
    get: HttpGet = _get_json

    def query_batch(self, queries: Sequence[dict[str, object]]) -> list[dict[str, object]]:
        """Return one OSV result object per query, or raise on retrieval failure."""

        results: list[dict[str, object]] = []

        for offset in range(0, len(queries), OSV_BATCH_SIZE):
            batch = list(queries[offset : offset + OSV_BATCH_SIZE])
            payload = {"queries": batch}

            try:
                response_body = self.post(
                    self.endpoint,
                    dumps(payload).encode("utf-8"),
                    {"Content-Type": "application/json", "Accept": "application/json"},
                    self.timeout,
                )
            except HTTPError as error:
                if error.code == 429:
                    raise OsvRateLimitError("OSV service rate limit reached") from error
                raise OsvError(f"OSV service returned HTTP {error.code}") from error
            except (OSError, TimeoutError, URLError) as error:
                raise OsvError("OSV service could not be reached") from error

            try:
                decoded = loads(response_body)
            except (JSONDecodeError, UnicodeDecodeError) as error:
                raise OsvResponseError("OSV service returned invalid JSON") from error

            if not isinstance(decoded, dict) or not isinstance(decoded.get("results"), list):
                raise OsvResponseError("OSV service returned an invalid batch response")

            batch_results = decoded["results"]
            if len(batch_results) != len(batch) or not all(
                isinstance(result, dict) for result in batch_results
            ):
                raise OsvResponseError("OSV service returned mismatched batch results")

            for result in batch_results:
                enriched = dict(result)
                vulnerabilities = enriched.get("vulns")
                if isinstance(vulnerabilities, list):
                    detailed_vulnerabilities: list[object] = []
                    for vulnerability in vulnerabilities:
                        if not isinstance(vulnerability, dict):
                            detailed_vulnerabilities.append(vulnerability)
                            continue
                        if (
                            "affected" in vulnerability
                            or "modified" not in vulnerability
                            or not isinstance(vulnerability.get("id"), str)
                        ):
                            detailed_vulnerabilities.append(vulnerability)
                            continue
                        vulnerability_id = quote(vulnerability["id"], safe="")
                        try:
                            detail_body = self.get(
                                f"{self.endpoint.replace('/querybatch', '/vulns')}"
                                f"/{vulnerability_id}",
                                {"Accept": "application/json"},
                                self.timeout,
                            )
                            detail = loads(detail_body)
                        except HTTPError as error:
                            if error.code == 429:
                                raise OsvRateLimitError("OSV service rate limit reached") from error
                            raise OsvError(f"OSV service returned HTTP {error.code}") from error
                        except (OSError, TimeoutError, URLError) as error:
                            raise OsvError("OSV service could not be reached") from error
                        except (JSONDecodeError, UnicodeDecodeError) as error:
                            raise OsvResponseError(
                                "OSV service returned invalid vulnerability JSON"
                            ) from error
                        if not isinstance(detail, dict):
                            raise OsvResponseError("OSV service returned an invalid vulnerability")
                        if detail.get("id") != vulnerability["id"]:
                            raise OsvResponseError(
                                "OSV service returned a mismatched vulnerability identity"
                            )
                        detailed_vulnerabilities.append(detail)
                    enriched["vulns"] = detailed_vulnerabilities
                results.append(enriched)

        return results
