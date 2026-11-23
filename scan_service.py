"""
ScanService: Điều phối quá trình quét bảo mật.

Chức năng:
- Nhận cấu hình quét từ CLI.
- Lựa chọn Scanner phù hợp.
- Thực hiện kiểm thử SQLi hoặc Authentication.
- Thu thập và trả về kết quả.
"""

from __future__ import annotations

from enums import TestType, ScanStatus         

from base_scanner import BaseScanner
from auth_scanner import AuthScanner
from sqli_scanner import SQLiScanner

from test_result_schemas import TestResultCreate
from scan_schemas import ScanRequest, ScanResponse


class ScanService:

    # Cho phép gọi phương thức mà không cần tạo instance ScanService
    @staticmethod
    def run_scan(scan_request: ScanRequest) -> ScanResponse:

        #Tạo dictionary ánh xạ loại kiểm thử với class Scanner tương ứng
        scanner_mapping: dict[TestType, type[BaseScanner]] = {
            TestType.AUTH: AuthScanner,
            TestType.SQLI: SQLiScanner,
        }

        #Tạo danh sách lưu kết quả kiểm thử
        results: list[TestResultCreate] = []

        #Duyệt từng loại kiểm thử người dùng yêu cầu
        for test_type in scan_request.tests_to_run:

            #Tìm class Scanner tương ứng
            scanner_class = scanner_mapping.get(test_type)

            #Không thấy scanner thì bỏ qua lần lặp này
            if scanner_class is None:
                continue

            try:
                #Khởi tạo đối tượng Scanner.
                #Truyền URL, token và cấu hình request.
                scanner = scanner_class(
                    target_url=str(scan_request.target_url),
                    auth_token=scan_request.auth_token,
                    max_requests=scan_request.max_requests,
                )

                if test_type == TestType.AUTH:
                    scanner.password_check = scan_request.password_check
                    scanner.otp_check = scan_request.otp_check
                    scanner.username = scan_request.username
                    scanner.username_field = scan_request.username_field
                    scanner.success_key = scan_request.success_key
                    scanner.otp_length = scan_request.otp_length
                    scanner.otp_max_attempts = scan_request.otp_max_attempts
                    scanner.request_data = scan_request.request_data
                    scanner.invalid_token_method = scan_request.invalid_token_method
                    scanner.invalid_token_field = scan_request.invalid_token_field
                    scanner.invalid_token_data = scan_request.invalid_token_data
                    scanner.forged_subject = scan_request.forged_subject

                #Thực hiện kiểm thử bảo mật.
                #Phương thức scan() trả về TestResultCreate
                result = scanner.scan()

                #Thêm kết quả vào danh sách.
                results.append(result)

            except Exception as e:

                #Nếu Scanner gặp lỗi, tạo một kết quả có trạng thái ERROR => Tiếp tục xử lý Scanner tiếp theo
                results.append(
                    TestResultCreate(
                        test_name=test_type,
                        status=ScanStatus.ERROR,
                        details=f"Scanner error: {str(e)}",
                        evidence_json={
                            "error": str(e)
                        },
                    )
                )

        #Tạo đối tượng chứa toàn bộ kết quả.
        return ScanResponse(
            target_url=str(scan_request.target_url),
            test_results=results,
        )
