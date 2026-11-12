"""
SQL injection vulnerability scanner
Tối giản, hỗ trợ param linh hoạt và so sánh vi sai 1:1
"""

import time
import statistics
from typing import Any

from core.enums import (
    ScanStatus,
    Severity,
    TestType,
)
from schemas.test_result_schemas import TestResultCreate

from .payloads import SQLiPayloads
from .base_scanner import BaseScanner


class SQLiScanner(BaseScanner):
    """
    Scanner phát hiện lỗ hổng SQL Injection:
    - Error-based SQLi
    - Boolean-based blind SQLi (so sánh vi sai cặp 1:1)
    - Time-based blind SQLi (thử lặp và tính độ trễ theo DBMS)
    """

    def __init__(
        self,
        target_url: str,
        auth_token: str | None = None,
        max_requests: int | None = None,
        endpoint: str = "/",          # Hỗ trợ tùy biến endpoint, mặc định "/"
        param_name: str = "id",       # Hỗ trợ tùy biến param, mặc định "id"
    ):
        super().__init__(target_url, auth_token, max_requests)
        self.endpoint = endpoint
        self.param_name = param_name

    def scan(self) -> TestResultCreate:
        """Thực thi quét theo chiến lược Fail-Fast (phát hiện lỗi là dừng ngay)"""
        
        # 1. Kiểm tra Error-based
        error_test = self._test_error_based_sqli()
        if error_test["vulnerable"]:
            return self._create_vulnerable_result(
                details=f"Error-based SQL injection detected: {error_test['database_type']}",
                evidence=error_test,
                severity=Severity.CRITICAL,
                recommendations=[
                    "Use parameterized queries (prepared statements)",
                    "Never concatenate user input into SQL queries",
                    "Disable detailed error messages in production",
                ],
            )

        # 2. Kiểm tra Boolean-based
        boolean_test = self._test_boolean_based_sqli()
        if boolean_test["vulnerable"]:
            return self._create_vulnerable_result(
                details=f"Boolean-based blind SQL injection detected ({boolean_test['context']})",
                evidence=boolean_test,
                severity=Severity.CRITICAL,
                recommendations=[
                    "Use parameterized queries for all database operations",
                    "Implement proper input validation",
                ],
            )

        # 3. Kiểm tra Time-based
        time_test = self._test_time_based_sqli()
        if time_test["vulnerable"]:
            return self._create_vulnerable_result(
                details=f"Time-based blind SQL injection detected: {time_test['database_type']}",
                evidence=time_test,
                severity=Severity.CRITICAL,
                recommendations=[
                    "Use parameterized queries exclusively",
                    "Monitor for unusual response time patterns",
                ],
            )

        # Trả về kết quả an toàn nếu không phát hiện lỗ hổng
        return TestResultCreate(
            test_name=TestType.SQLI,
            status=ScanStatus.SAFE,
            severity=Severity.INFO,
            details=f"No SQL injection detected on parameter '{self.param_name}'",
            evidence_json={
                "endpoint": self.endpoint,
                "param_tested": self.param_name,
                "error_test": error_test,
                "boolean_test": boolean_test,
                "time_test": time_test,
            },
            recommendations_json=[
                "Continue using parameterized queries",
                "Regularly update security testing",
            ],
        )

    def _test_error_based_sqli(self) -> dict[str, Any]:
        """Kiểm tra lỗi hiển thị cú pháp CSDL"""
        error_signatures = SQLiPayloads.get_error_signatures()

        for payload in SQLiPayloads.ERROR_BASED:
            try:
                # Dùng params={...} thay vì f"/?id={payload}"
                response = self.make_request(
                    "GET",
                    self.endpoint,
                    params={self.param_name: payload},
                )
                response_text = response.text.lower()

                for db_type, signatures in error_signatures.items():
                    for signature in signatures:
                        if signature in response_text:
                            return {
                                "vulnerable": True,
                                "database_type": db_type,
                                "payload": payload,
                                "status_code": response.status_code,
                                "error_signature": signature,
                                "response_excerpt": response.text[:400],
                            }
            except Exception:
                continue

        return {"vulnerable": False, "description": "No database errors detected"}

    def _test_boolean_based_sqli(self) -> dict[str, Any]:
        """Kiểm tra Boolean-based bằng cách so sánh từng CẶP True/False 1:1"""
        for pair in SQLiPayloads.BOOLEAN_PAIRS:
            try:
                res_true = self.make_request(
                    "GET",
                    self.endpoint,
                    params={self.param_name: pair["true"]},
                )
                res_false = self.make_request(
                    "GET",
                    self.endpoint,
                    params={self.param_name: pair["false"]},
                )

                if res_true and res_false:
                    len_true = len(res_true.text)
                    len_false = len(res_false.text)
                    diff = abs(len_true - len_false)

                    # Nếu chênh lệch độ dài phản hồi đáng kể (> 50 bytes)
                    if diff > 50:
                        return {
                            "vulnerable": True,
                            "context": pair["name"],
                            "payload_pair": f"TRUE: {pair['true']} | FALSE: {pair['false']}",
                            "length_difference": diff,
                            "true_length": len_true,
                            "false_length": len_false,
                            "confidence": "HIGH" if diff > 200 else "MEDIUM",
                        }
            except Exception:
                continue

        return {"vulnerable": False, "description": "No boolean-based SQLi detected"}

    def _test_time_based_sqli(self, delay_seconds: int = 3) -> dict[str, Any]:
        """
        Kiểm tra Time-based: Lặp trực tiếp từ dict TIME_BASED và đo 2 lần lấy trung bình
        """
        try:
            # Đo mốc thời gian phản hồi thông thường (Baseline)
            baseline_mean, _ = self.get_baseline_timing(self.endpoint)
            expected_delay_time = baseline_mean + delay_seconds

            # Lặp trực tiếp qua từng DBMS mà không cần 'p for p in ... if'
            for db_type, payloads in SQLiPayloads.TIME_BASED.items():
                for payload in payloads:
                    delay_times = []

                    # Đo 2 lần lặp để loại trừ lag ngẫu nhiên của mạng
                    for _ in range(2):
                        try:
                            response = self.make_request(
                                "GET",
                                self.endpoint,
                                params={self.param_name: payload},
                                timeout=delay_seconds + 5,
                            )
                            elapsed = getattr(response, "request_time", 0.0)
                            delay_times.append(elapsed)
                        except Exception:
                            # Không gán bừa thời gian delay nếu rớt mạng thật sự
                            pass

                        time.sleep(0.5)

                    # Nếu cả 2 lần đều thu được mẫu thời gian hợp lệ
                    if len(delay_times) == 2:
                        avg_delay = statistics.mean(delay_times)

                        # Cho phép dung sai 0.7 giây do trễ mạng
                        if avg_delay >= (expected_delay_time - 0.7):
                            return {
                                "vulnerable": True,
                                "database_type": db_type,
                                "payload": payload,
                                "baseline_time": f"{baseline_mean:.3f}s",
                                "response_time": f"{avg_delay:.3f}s",
                                "expected_delay": f"{expected_delay_time:.3f}s",
                                "individual_times": [f"{t:.3f}s" for t in delay_times],
                            }

            return {
                "vulnerable": False,
                "baseline_time": f"{baseline_mean:.3f}s",
                "description": "No time-based SQLi detected",
            }

        except Exception as e:
            return {
                "vulnerable": False,
                "error": str(e),
                "description": "Error testing time-based SQLi",
            }

    def _create_vulnerable_result(
        self,
        details: str,
        evidence: dict[str, Any],
        severity: Severity = Severity.CRITICAL,
        recommendations: list[str] | None = None,
    ) -> TestResultCreate:
        """Hàm phụ trợ tạo đối tượng kết quả lỗ hổng theo schema chuẩn"""
        return TestResultCreate(
            test_name=TestType.SQLI,
            status=ScanStatus.VULNERABLE,
            severity=severity,
            details=details,
            evidence_json=evidence,
            recommendations_json=recommendations or [],
        )