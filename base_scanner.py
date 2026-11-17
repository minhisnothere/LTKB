from __future__ import annotations
import time #measure response time and delay requests
import random #generate random-like values
import statistics #analyze collected measurements
from typing import Any #the typing module is used to specify what types of data a variable, parameter, function should contain or return
#Any is a special type hint that can be used to indicate that a variable, parameter, or return value can be of any type. It is often used when the type of a variable is not known or when a function can accept multiple types of arguments.

from urllib.parse import urljoin #urllib.parse is used to parse, combine and encode URLs 
#urljoin() combines a base URL with another URL reference to produce a complete URL
from abc import ABC, abstractmethod #abc module is used to define a common structure that other classes must follow

import requests
from config import settings #config isn't a standard built-in python module
from test_result_schemas import TestResultCreate 
#schema is a blueprint that describes what data should look like

class BaseScanner(ABC):
    def __init__(
            self,
            target_url: str,
            auth_token: str | None = None,
            max_requests: int | None = None,
    ):
        self.target_url = target_url
        self.auth_token = auth_token
        self.max_requests = max_requests or settings.DEFAULT_MAX_REQUESTS
        self.session = self._create_session()
        self.last_request_time = 0.0
        self.request_count = 0

    def _create_session(self) -> requests.Session:
        session = requests.Session()
        session.headers.update(
            {
                "User-Agent": f"{settings.APP_NAME}/{settings.VERSION}",
                "Accept": "application/json",
            }
        )
        if self.auth_token:
            session.headers.update(
                    {
                        "Authorization": f"Bearer {self.auth_token}"
                    }
                )
        return session

    def _wait_before_request(
            self,
            jitter_ms: int | None = None
    ):
        if jitter_ms is None:
            jitter_ms = settings.DEFAULT_JITTER_MS

        required_delay = settings.SCANNER_RATE_LIMIT_WINDOW_SECONDS / self.max_requests
        jitter = random.uniform(0, jitter_ms / 1000.0)
        elapsed = time.time() - self.last_request_time
        if elapsed < required_delay + jitter:
            time.sleep(required_delay + jitter - elapsed)
        else:
            time.sleep(jitter)

        self.last_request_time = time.time()

    def make_request(
            self,
            method: str,
            endpoint: str,
            retry_rate_limited: bool = True,
            retry_server_errors: bool = True,
            **kwargs: Any,
    ):
        self._wait_before_request()

        url = urljoin(self.target_url, endpoint)
        retry_count = 0
        backoff_factor = 2.0

        kwargs.setdefault("timeout", settings.SCANNER_CONNECTION_TIMEOUT)
        while retry_count <= settings.DEFAULT_RETRY_COUNT:
            try:
                start_time = time.time()
                response = self.session.request(method, url, **kwargs)
                setattr(
                    response,
                    "request_time",
                    time.time() - start_time
                )
                self.request_count += 1

                if response.status_code == 429 and retry_rate_limited:
                    retry_after = response.headers.get(
                        "Retry-After",
                        str(settings.DEFAULT_RETRY_WAIT_SECONDS)
                    )
                    wait_time = (
                            int(retry_after) if retry_after.isdigit() else
                            settings.DEFAULT_RETRY_WAIT_SECONDS
                        )
                    time.sleep(wait_time)
                    retry_count += 1
                    continue
                if (
                    retry_server_errors
                    and response.status_code >= 500
                    and retry_count < settings.DEFAULT_RETRY_COUNT
                ):
                    wait_time = backoff_factor**retry_count
                    time.sleep(wait_time)
                    retry_count += 1
                    continue

                return response
            except (requests.Timeout, requests.ConnectionError):
                if retry_count < settings.DEFAULT_RETRY_COUNT:
                    wait_time = backoff_factor**retry_count
                    time.sleep(wait_time)
                    retry_count += 1
                else:
                    raise

    def get_baseline_timing(
            self,
            endpoint: str,
            samples: int | None = None
    ) -> tuple[float, float]:
        if samples is None:
            samples = settings.DEFAULT_BASELINE_SAMPLES

        times=[]

        for _ in range(samples):
            response = self.make_request("GET", endpoint)
            times.append(getattr(response, "request_time", 0.0))
            time.sleep(0.5)

        return statistics.mean(times), statistics.stdev(times)

    def collect_evidence(
            self,
            response: requests.Response,
            payload: Any | None = None,
            **additional_data: Any,
    ) -> dict[str, Any]:
        evidence = {
            "status_code": response.status_code,
            "response_time_ms": round(getattr(response, "request_time", 0.0) * 1000, 2),
            "response_length": len(response.text),
            "headers": self._redact_sensitive_headers(dict(response.headers)),
        }
        if payload is not None:
            evidence["payload"] = str(payload)

        evidence.update(additional_data)
        return evidence

    def _redact_sensitive_headers(
        self,
        headers: dict[str, str]
    ) -> dict[str, str]:
        sensitive_headers = {"authorization", "cookie", "x-api-key", "x-auth-token"}
        redacted = {}
        for key, value in headers.items():
            if key.lower() in sensitive_headers:
                redacted[key] = "[REDACTED]"
            else:
                redacted[key] = value
        return redacted

    @abstractmethod
    def scan(self) -> TestResultCreate:
        pass
