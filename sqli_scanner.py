from difflib import SequenceMatcher
from urllib.parse import urlparse, parse_qs
from enums import ScanStatus, TestType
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
        # Chỉ trích xuất đúng 1 tham số đầu tiên trên URL
        query_dict = parse_qs(urlparse(self.target_url).query)
        self.param_name = list(query_dict.keys())[0] if query_dict else None
        self.orig_val = query_dict[self.param_name][0] if (self.param_name and query_dict.get(self.param_name)) else "1"

    def scan(self) -> TestResultCreate:
        if not self.param_name:
            return TestResultCreate(
                test_name=TestType.SQLI,
                status=ScanStatus.ERROR,
                details="No query parameter found in target URL for SQLi testing",
                evidence_json={"error": "Missing query parameter"},
            )

        error_based_test = self._test_error_based_sqli()
        if error_based_test["vulnerable"]:
            return self._create_vulnerable_result(
                details=f"Error-based SQL injection detected: {error_based_test['database_type']}",
                evidence=error_based_test,
            )

        boolean_based_test = self._test_boolean_based_sqli()
        if boolean_based_test["vulnerable"]:
            return self._create_vulnerable_result(
                details="Boolean-based blind SQL injection detected",
                evidence=boolean_based_test,
            )

        time_based_test = self._test_time_based_sqli()
        if time_based_test["vulnerable"]:
            return self._create_vulnerable_result(
                details=f"Time-based blind SQL injection detected: {time_based_test['database_type']}",
                evidence=time_based_test,
            )

        return TestResultCreate(
            test_name=TestType.SQLI,
            status=ScanStatus.SAFE,
            details="No SQL injection vulnerabilities detected",
            evidence_json={
                "error_based_test": error_based_test,
                "boolean_based_test": boolean_based_test,
                "time_based_test": time_based_test,
            },
        )

    def _test_error_based_sqli(self):
        error_signatures = SQLiPayloads.get_error_signatures()
        basic_payloads = SQLiPayloads.ERROR_BASED
        #Gửi req và so sánh phản hồi để ghi nhận lỗi
        for payload in basic_payloads:
            try:
                response = self.make_request("GET", "", params={self.param_name: payload})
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
                                "response_excerpt": response.text[:500],
                            }
            except Exception:
                continue

        return {
            "vulnerable": False,
            "payloads_tested": len(basic_payloads),
            "description": "No database errors detected",
        }

    def _test_boolean_based_sqli(self):
        try:
            # Baseline ban đầu
            baseline_response = self.make_request("GET", "", params={self.param_name: self.orig_val})
            baseline_status = baseline_response.status_code
            baseline_text = baseline_response.text

            if baseline_status != 200:
                return {
                    "vulnerable": False,
                    "description": "Baseline request failed",
                    "baseline_status": baseline_status,
                }

            test_pairs = SQLiPayloads.get_boolean_pairs()

            for true_payload, false_payload in test_pairs:
                res_true = self.make_request("GET", "", params={self.param_name: true_payload})
                res_false = self.make_request("GET", "", params={self.param_name: false_payload})

                status_true = res_true.status_code
                status_false = res_false.status_code

                #So sánh sự khác biệt HTTP status code
                if status_true == baseline_status and status_false != status_true:
                    return {
                        "vulnerable": True,
                        "type": "Status-code based boolean difference",
                        "true_payload": true_payload,
                        "false_payload": false_payload,
                        "status_true": status_true,
                        "status_false": status_false,
                        "confidence": "HIGH",
                    }

                #Nếu cùng status code thì đo độ tương đồng dữ liệu
                if status_true == baseline_status and status_false == baseline_status:
                    sim_true = SequenceMatcher(None, baseline_text, res_true.text).ratio()
                    sim_false = SequenceMatcher(None, baseline_text, res_false.text).ratio()
                    ratio_diff = sim_true - sim_false

                    if sim_true >= 0.90 and ratio_diff >= 0.05:
                        return {
                            "vulnerable": True,
                            "type": "Similarity-ratio based boolean difference",
                            "true_payload": true_payload,
                            "false_payload": false_payload,
                            "sim_true": round(sim_true, 4),
                            "sim_false": round(sim_false, 4),
                            "ratio_difference": round(ratio_diff, 4),
                            "confidence": "HIGH" if ratio_diff >= 0.15 else "MEDIUM",
                        }

            return {
                "vulnerable": False,
                "description": "No boolean-based SQLi detected across all test pairs",
            }
        except Exception as e:
            return {"vulnerable": False, "error": str(e), "description": "Error testing boolean-based SQLi"}

    def _test_time_based_sqli(self, delay_seconds: int = 5):
        #Ép database sleep 5 giây
        try:
            #Gửi 1 request bình thường để lấy thời gian phản hồi gốc
            res_normal = self.make_request("GET", "", params={self.param_name: self.orig_val})
            baseline_time = getattr(res_normal, "request_time", 0.0)

            #Duyệt qua các payload sleep
            for payload in SQLiPayloads.TIME_BASED_BLIND:
                try:
                    res = self.make_request(
                        "GET", "", 
                        params={self.param_name: payload}, 
                        timeout=delay_seconds + 3
                    )
                    elapsed = getattr(res, "request_time", 0.0)
                    if elapsed >= baseline_time + delay_seconds - 1:
                        # Nhận diện xem payload thành công ứng với database nào
                        db_type = ( "PostgreSQL" if "PG_SLEEP" in payload.upper() else
                                    "MySQL" if "SLEEP" in payload.upper() else
                                    "MSSQL" if "WAITFOR" in payload.upper() else
                                    "Oracle" if "DBMS_PIPE" in payload.upper() or "DBMS_LOCK" in payload.upper() else
                                    "Unknown")

                        return {
                            "vulnerable": True,
                            "database_type": db_type,
                            "payload": payload,
                            "baseline_time": f"{baseline_time:.2f}s",
                            "response_time": f"{elapsed:.2f}s",
                            "expected_delay": f"{delay_seconds}s",
                        }
                except Exception:
                    continue

            return {"vulnerable": False, "description": "No time-based SQLi detected"}

        except Exception as e:
            return {"vulnerable": False, "error": str(e), "description": "Error testing time-based SQLi"}

    def _create_vulnerable_result(self, details: str, evidence:dict ) -> TestResultCreate:
        return TestResultCreate(
            test_name=TestType.SQLI,
            status=ScanStatus.VULNERABLE,
            details=details,
            evidence_json=evidence,
        )
