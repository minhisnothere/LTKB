import time
import statistics
from urllib.parse import urlparse, parse_qs
from typing import Any

from enums import (
    ScanStatus,
    TestType,
)
from test_result_schemas import TestResultCreate

from payload import SQLiPayloads
from base_scanner import BaseScanner


class SQLiScanner(BaseScanner):
    def __init__(
        self,
        target_url: str,
        auth_token: str | None = None,
        max_requests: int | None = None,
    ):
        super().__init__(
            target_url=target_url,
            auth_token=auth_token,
            max_requests=max_requests,
        )
        query_dict = parse_qs(urlparse(self.target_url).query)
        self.param_name = list(query_dict.keys())[0] if query_dict else None
    
    def scan(self) -> TestResultCreate:
        if not self.param_name:
            return TestResultCreate(
                test_name=TestType.SQLI,
                status=ScanStatus.ERROR,
                details="No query parameter found in target URL for SQLi testing",
                evidence_json={"error": "Missing query parameter"},
            )
        #Thực hiện quét SQLI,kết quả đầu ra trả về ở TestResultCreate
        error_based_test = self._test_error_based_sqli()
        if error_based_test["vulnerable"]:
            return self._create_vulnerable_result(
                details =
                f"Error-based SQL injection detected: {error_based_test['database_type']}",
                evidence = error_based_test,
               
            )

        boolean_based_test = self._test_boolean_based_sqli()
        if boolean_based_test["vulnerable"]:
            return self._create_vulnerable_result(
                details = "Boolean-based blind SQL injection detected",
                evidence = boolean_based_test,
               
            )

        time_based_test = self._test_time_based_sqli()
        if time_based_test["vulnerable"]:
            return self._create_vulnerable_result(
                details =
                f"Time-based blind SQL injection detected: {time_based_test['database_type']}",
                evidence = time_based_test,
                
            )

        return TestResultCreate(
            test_name = TestType.SQLI,
            status = ScanStatus.SAFE,
            details = "No SQL injection vulnerabilities detected",
            evidence_json = {
                "error_based_test": error_based_test,
                "boolean_based_test": boolean_based_test,
                "time_based_test": time_based_test,
            },
          
        )

    def _test_error_based_sqli(self):
        #Hàm kiểm tra error-base bằng cách đưa payload vào tham số đầu vào và tìm các dấu hiệu lỗi ở response
        #Kết quả trả về là dạng dict
        error_signatures = SQLiPayloads.get_error_signatures()

        basic_payloads = SQLiPayloads.BASIC_AUTHENTICATION_BYPASS

        for payload in basic_payloads:
            try:
                response = self.make_request("GET", f"/?{self.param_name}={payload}")

                response_text_lower = response.text.lower()

                for db_type, signatures in error_signatures.items():
                    for signature in signatures:
                        if signature in response_text_lower:
                            return {
                                "vulnerable": True,
                                "database_type": db_type,
                                "payload": payload,
                                "status_code": response.status_code,
                                "error_signature": signature,
                                "response_excerpt":
                                response.text[: 500],
                            }

            except Exception:
                continue

        return {
            "vulnerable": False,
            "payloads_tested": len(basic_payloads),
            "description": "No database errors detected",
        }

    def _test_boolean_based_sqli(self):
        #Kiểm tra boolean-based, so sánh phản hồi từ những điều kiện đúng,sai được truyền vào
        #Kết quả trả về dạng dict
        try:
            baseline_response = self.make_request("GET", "/?{self.param_name}=1")
            baseline_length = len(baseline_response.text)
            baseline_status = baseline_response.status_code

            if baseline_status != 200:
                return {
                    "vulnerable": False,
                    "description": "Baseline request failed",
                    "baseline_status": baseline_status,
                }

            boolean_payloads = SQLiPayloads.BOOLEAN_BASED_BLIND
            true_payloads = [
                p for p in boolean_payloads
                if "AND '1'='1" in p or "AND 1=1" in p
            ]
            false_payloads = [
                p for p in boolean_payloads if "AND '1'='2" in p
                or "AND 1=2" in p or "AND 1=0" in p
            ]

            true_lengths = []
            for payload in true_payloads:
                response = self.make_request("GET", f"/?{self.param_name}={payload}")
                true_lengths.append(len(response.text))

            false_lengths = []
            for payload in false_payloads:
                response = self.make_request("GET", f"/?{self.param_name}={payload}")
                false_lengths.append(len(response.text))

            avg_true = statistics.mean(true_lengths)
            avg_false = statistics.mean(false_lengths)

            length_diff = abs(avg_true - avg_false)

            if length_diff > 100 and avg_true != avg_false:
                return {
                    "vulnerable":
                    True,
                    "baseline_length":
                    baseline_length,
                    "true_condition_avg_length":
                    avg_true,
                    "false_condition_avg_length":
                    avg_false,
                    "length_difference":
                    length_diff,
                    "confidence":
                    "HIGH" if length_diff > 500 else "MEDIUM",
                }

            return {
                "vulnerable": False,
                "description": "No boolean-based SQLi detected",
                "length_difference": length_diff,
            }

        except Exception as e:
            return {
                "vulnerable": False,
                "error": str(e),
                "description": "Error testing boolean-based SQLi",
            }

    def _test_time_based_sqli(self,delay_seconds: int = 5):
        #Hàm kiểm tra time-based,bằng cách so sánh thời gian phản hồi 
        #Kết quả trả về dạng dict
        try:
            baseline_mean, baseline_stdev = self.get_baseline_timing("/")

            threshold = baseline_mean + (3 * baseline_stdev)
            expected_delay_time = baseline_mean + delay_seconds

            all_time_payloads = SQLiPayloads.TIME_BASED_BLIND

            delay_payloads = {
                "mysql":
                [p for p in all_time_payloads if "SLEEP" in p],
                "postgres": [
                    p for p in all_time_payloads if "pg_sleep" in p
                ],
                "mssql": [
                    p for p in all_time_payloads if "WAITFOR" in p
                ],
            }

            for db_type, payloads in delay_payloads.items():
                for payload in payloads:
                    delay_times = []

                    for _ in range(3):
                        try:
                            response = self.make_request(
                                "GET",
                                f"/?{self.param_name}={payload}",
                                timeout = delay_seconds + 10,
                            )
                            elapsed = getattr(
                                response,
                                "request_time",
                                0.0
                            )
                            delay_times.append(elapsed)

                        except Exception:
                            delay_times.append(delay_seconds + 10)

                        time.sleep(1)

                    avg_delay = statistics.mean(delay_times)

                    if avg_delay >= expected_delay_time - 1:
                        confidence = "HIGH" if avg_delay >= expected_delay_time else "MEDIUM"

                        return {
                            "vulnerable":
                            True,
                            "database_type":
                            db_type,
                            "payload":
                            payload,
                            "baseline_time":
                            f"{baseline_mean:.3f}s",
                            "response_time":
                            f"{avg_delay:.3f}s",
                            "expected_delay":
                            f"{expected_delay_time:.3f}s",
                            "confidence":
                            confidence,
                            "individual_times":
                            [f"{t:.3f}s" for t in delay_times],
                        }

            return {
                "vulnerable": False,
                "baseline_time": f"{baseline_mean:.3f}s",
                "threshold": f"{threshold:.3f}s",
                "description": "No time-based SQLi detected",
            }

        except Exception as e:
            return {
                "vulnerable": False,
                "error": str(e),
                "description": "Error testing time-based SQLi",
            }

    def _create_vulnerable_result(
        #Hàm in kết quả
        self,
        details: str,
        evidence: dict[str,Any],
       
    ) -> TestResultCreate:
        return TestResultCreate(
            test_name = TestType.SQLI,
            status = ScanStatus.VULNERABLE,
            details = details,
            evidence_json = evidence,
        )
