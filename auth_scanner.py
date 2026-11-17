import base64
import json
from pathlib import Path
from typing import Any

from base_scanner import BaseScanner
from enums import ScanStatus, TestType
from payload import AuthPayloads
from test_result_schemas import TestResultCreate


class AuthScanner(BaseScanner):
    def scan(self) -> TestResultCreate:
        evidence: dict[str, Any] = {}

        if self.auth_token:
            jwt_test = self.test_jwt_vulnerabilities()
            evidence["jwt_test"] = jwt_test
            if jwt_test["vulnerable"]:
                return self.create_vulnerable_result("JWT vulnerabilities detected.", evidence)

        invalid_token_test = self.test_invalid_token()
        evidence["invalid_token_test"] = invalid_token_test
        if invalid_token_test["vulnerable"]:
            return self.create_vulnerable_result(
                "Invalid tokens are accepted by endpoint.", evidence
            )

        if getattr(self, "password_check", False):
            password_test = self.dict_attack()
            evidence["password_test"] = password_test
            if password_test["vulnerable"]:
                return self.create_vulnerable_result("Weak password accepted by endpoint.", evidence)

        if getattr(self, "otp_check", False):
            otp_test = self.brute_force_otp()
            evidence["otp_test"] = otp_test
            if otp_test["vulnerable"]:
                return self.create_vulnerable_result("OTP weakness detected.", evidence)

        return TestResultCreate(
            test_name=TestType.AUTH,
            status=ScanStatus.SAFE,
            details="No authentication vulnerabilities detected.",
            evidence_json=evidence,
        )

    def test_jwt_vulnerabilities(self) -> dict[str, Any]:
        if not self.auth_token or self.auth_token.count(".") != 2:
            return {"vulnerable": False, "description": "No valid JWT token is provided."}

        none_alg_test = self.test_none_alg()
        signature_removal_test = self.test_removing_signature()
        return {
            "vulnerable": (
                none_alg_test["vulnerable"]
                or signature_removal_test["vulnerable"]
            ),
            "description": "JWT vulnerability checks completed.",
            "none_algorithm": none_alg_test,
            "signature_removal": signature_removal_test,
        }

    def is_success(self, response: Any) -> bool:
        success_key = getattr(self, "success_key", None)
        return 200 <= response.status_code < 300 and (
            not success_key or success_key.lower() in response.text.lower()
        )

    def test_invalid_token(self) -> dict[str, Any]:
        accepted_invalid_tokens = []
        method = getattr(self, "invalid_token_method", "GET").upper()
        token_field = getattr(self, "invalid_token_field", None)
        request_data = getattr(self, "invalid_token_data", {})

        for invalid_token in AuthPayloads.INVALID_TOKEN_FORMATS:
            try:
                request_kwargs: dict[str, Any] = {
                    "headers": {"Authorization": f"Bearer {invalid_token}"},
                }
                if token_field:
                    request_kwargs["json"] = {**request_data, token_field: invalid_token}
                elif request_data:
                    request_kwargs["json"] = request_data
                response = self.make_request(
                    method,
                    "",
                    retry_rate_limited=False,
                    retry_server_errors=False,
                    **request_kwargs,
                )
            except Exception as error:
                return {
                    "vulnerable": False,
                    "description": "Invalid-token check failed.",
                    "error": str(error),
                }

            if self.is_success(response):
                accepted_invalid_tokens.append(
                    {"token": invalid_token, **self.collect_evidence(response)}
                )

        return {
            "vulnerable": bool(accepted_invalid_tokens),
            "accepted_invalid_tokens": accepted_invalid_tokens,
            "tokens_tested": len(AuthPayloads.INVALID_TOKEN_FORMATS),
        }

    def test_removing_signature(self) -> dict[str, Any]:
        try:
            header, payload, _ = self.auth_token.split(".")
            response = self.make_request(
                "GET",
                "",
                headers={"Authorization": f"Bearer {header}.{payload}."},
                retry_rate_limited=False,
                retry_server_errors=False,
            )
            if self.is_success(response):
                return {
                    "vulnerable": True,
                    "description": "JWT signature removal check.",
                    "evidence": self.collect_evidence(response),
                }

            claims = self.base64url_decode(payload)
            forged_subject = getattr(self, "forged_subject", None)
            if forged_subject:
                claims["sub"] = forged_subject
            forged_payload = self.base64url_encode(
                json.dumps(claims, separators=(",", ":"))
            )
            forged_signature = self.base64url_encode("invalid-signature")
            response = self.make_request(
                "GET",
                "",
                headers={
                    "Authorization": f"Bearer {header}.{forged_payload}.{forged_signature}"
                },
                retry_rate_limited=False,
                retry_server_errors=False,
            )
            return {
                "vulnerable": self.is_success(response),
                "description": "Forged JWT signature check.",
                "subject_modified": bool(forged_subject),
                "evidence": self.collect_evidence(response),
            }
        except Exception as error:
            return {
                "vulnerable": False,
                "description": "Signature removal check failed.",
                "error": str(error),
            }

    def test_none_alg(self) -> dict[str, Any]:
        try:
            _, payload, _ = self.auth_token.split(".")
            for variant in AuthPayloads.get_jwt_none_variants():
                header = self.base64url_encode(json.dumps({"alg": variant, "typ": "JWT"}))
                response = self.make_request(
                    "GET",
                    "",
                    headers={"Authorization": f"Bearer {header}.{payload}."},
                    retry_rate_limited=False,
                    retry_server_errors=False,
                )
                if self.is_success(response):
                    return {
                        "vulnerable": True,
                        "description": "JWT None Algorithm accepted.",
                        "algorithm_variant": variant,
                        "evidence": self.collect_evidence(response),
                    }
            return {"vulnerable": False, "description": "None algorithm rejected."}
        except Exception as error:
            return {
                "vulnerable": False,
                "description": "None algorithm check failed.",
                "error": str(error),
            }

    def base64url_decode(self, data: str):
        padding = "=" * (-len(data) % 4)
        return json.loads(base64.urlsafe_b64decode(data + padding))

    def base64url_encode(self, data: str):
        return base64.urlsafe_b64encode(data.encode()).decode().rstrip("=")

    def dict_attack(self):
        username = getattr(self, "username", None)
        if not username:
            return {"vulnerable": False, "description": "No username provided."}

        wordlist = [
            "password", "password1", "123456", "12345678", "admin",
            "admin123", "welcome", "qwerty", "letmein", "changeme",
        ]
        try:
            with Path(__file__).with_name("passwords.txt").open(
                "r", encoding="utf-8"
            ) as file:
                wordlist = [line.strip() for line in file if line.strip()]
        except FileNotFoundError:
            pass

        request_data = getattr(self, "request_data", {})
        username_field = getattr(self, "username_field", "username")
        for password in wordlist[: self.max_requests]:
            try:
                response = self.make_request(
                    "POST",
                    "",
                    json={
                        **request_data,
                        username_field: username,
                        "password": password,
                    },
                    retry_rate_limited=False,
                    retry_server_errors=False,
                )
            except Exception as error:
                return {
                    "vulnerable": False,
                    "description": "Password check failed.",
                    "error": str(error),
                }

            if response.status_code in {429, 503}:
                return {
                    "vulnerable": False,
                    "description": "Rate limit enforced.",
                    "attempts": self.request_count,
                }
            if self.is_success(response):
                return {
                    "vulnerable": True,
                    "password": password,
                    "evidence": self.collect_evidence(response),
                }

        return {"vulnerable": False, "description": "No weak password accepted."}

    def brute_force_otp(self):
        otp_length = getattr(self, "otp_length", 4)
        otp_max_attempts = getattr(self, "otp_max_attempts", None)
        attempts = min(
            10 ** otp_length,
            self.max_requests,
            otp_max_attempts or 10 ** otp_length,
        )
        request_data = getattr(self, "request_data", {})

        for value in range(attempts):
            otp = f"{value:0{otp_length}d}"
            print(f"\rBruteforce OTP: {otp}", end="", flush=True)
            try:
                response = self.make_request(
                    "POST",
                    "",
                    json={**request_data, "otp": otp},
                    retry_rate_limited=False,
                    retry_server_errors=False,
                )
            except Exception as error:
                print()
                return {
                    "vulnerable": False,
                    "description": "OTP check failed.",
                    "error": str(error),
                }

            if response.status_code in {429, 503}:
                print()
                return {
                    "vulnerable": False,
                    "description": "Rate limit enforced.",
                    "attempts": value + 1,
                    "status_code": response.status_code,
                }
            if self.is_success(response):
                print(f"\nOTP found: {otp}")
                return {
                    "vulnerable": True,
                    "description": "OTP brute-force succeeded.",
                    "otp": otp,
                    "evidence": self.collect_evidence(response),
                }

        print()
        return {
            "vulnerable": True,
            "description": "No OTP rate limit observed.",
            "attempts": attempts,
            "rate_limit_detected": False,
        }

    def create_vulnerable_result(self, details: str, evidence: dict[str, Any]):
        return TestResultCreate(
            test_name=TestType.AUTH,
            status=ScanStatus.VULNERABLE,
            details=details,
            evidence_json=evidence,
        )
