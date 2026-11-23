"""
CLI cho API Security Scanner
- Nhận tham số từ terminal, gọi Scanner
- Hiển thị kết quả
"""



import argparse #đọc dữ liệu tham số người dùng nhập trên terminal
import json
from pydantic import ValidationError

from enums import TestType
from scan_schemas import ScanRequest
from scan_service import ScanService

def main():
    #Tạo bộ xử lý tham số dòng lệnh
    parser = argparse.ArgumentParser(
        description="API Security Scanner - SQLi & Authentication"
    )

    parser.add_argument(
        "-u", "--url",
        required=True,
        help="Target API URL"
    )

    parser.add_argument(
        "--scan",
        nargs="+",
        required=True,
        choices=["sqli","auth"],
        help="Security tests to run"
    )

    parser.add_argument(
        "--token",
        default=None,
        help="Authentication token"
    )

    parser.add_argument(
        "--max-requests",
        type=int,
        default=None,
        help="Maximum requests per scanner"
    )

    parser.add_argument(
        "--password",
        action="store_true",
        help="Check the target login endpoint with common weak passwords"
    )

    parser.add_argument(
        "--otp",
        action="store_true",
        help="Check the target OTP endpoint for brute-force protection"
    )

    parser.add_argument(
        "--username",
        default=None,
        help="Username used with --password"
    )

    parser.add_argument(
        "--username-field",
        default="username",
        help="Request field used for --username, such as email"
    )

    parser.add_argument(
        "--success-key",
        default=None,
        help="Response text required to treat a 2xx authentication response as successful"
    )

    parser.add_argument(
        "--otp-length",
        type=int,
        default=4,
        help="OTP length used with --otp"
    )

    parser.add_argument(
        "--otp-max-attempts",
        type=int,
        default=None,
        help="Maximum OTP candidates to send"
    )

    parser.add_argument(
        "--data",
        default=None,
        help="JSON object merged into each --password or --otp request body"
    )

    parser.add_argument(
        "--invalid-token-method",
        choices=["GET", "POST", "PUT", "PATCH"],
        default="GET",
        help="HTTP method for invalid-token checks"
    )

    parser.add_argument(
        "--invalid-token-field",
        default=None,
        help="JSON field that receives each invalid token"
    )

    parser.add_argument(
        "--invalid-token-data",
        default=None,
        help="JSON object merged into invalid-token request bodies"
    )

    parser.add_argument(
        "--forged-subject",
        default=None,
        help="JWT subject used by the forged-signature check"
    )

    args = parser.parse_args() #đọc tham số người dùng nhập

    if args.password and not args.username:
        parser.error("--password requires --username")

    try:
        request_data_payload = json.loads(args.data) if args.data else {}
    except json.JSONDecodeError as error:
        parser.error(f"--data must be a JSON object: {error.msg}")

    if not isinstance(request_data_payload, dict):
        parser.error("--data must be a JSON object")

    try:
        invalid_token_data = json.loads(args.invalid_token_data) if args.invalid_token_data else {}
    except json.JSONDecodeError as error:
        parser.error(f"--invalid-token-data must be a JSON object: {error.msg}")

    if not isinstance(invalid_token_data, dict):
        parser.error("--invalid-token-data must be a JSON object")

    #Pydantic kiểm tra url, loại kiểm thử, giới hạn request
    request_data = {
        "target_url": args.url,
        "auth_token": args.token, 
        "tests_to_run": [
            TestType(test) for test in args.scan
        ],
        "password_check": args.password,
        "otp_check": args.otp,
        "username": args.username,
        "username_field": args.username_field,
        "success_key": args.success_key,
        "otp_length": args.otp_length,
        "otp_max_attempts": args.otp_max_attempts,
        "request_data": request_data_payload,
        "invalid_token_method": args.invalid_token_method,
        "invalid_token_field": args.invalid_token_field,
        "invalid_token_data": invalid_token_data,
        "forged_subject": args.forged_subject,
    }

    #chỉ truyền max_request nếu người dùng cung cấp, nếu không thì ScanRequest dùng giá trị mặc định
    if args.max_requests is not None:
        request_data["max_requests"] = args.max_requests

    try:
        scan_request = ScanRequest(**request_data)
    except ValidationError as e:
        parser.error(str(e))

    #gọi ScannerService thực hiện kiểm thử
    print(f"\n Target: {scan_request.target_url}")
    print(f"Tests: {','.join(args.scan)}")
    print("Starting security scan....\n")

    try:
        response = ScanService.run_scan(scan_request)
    except Exception as e:
        print(f"!!!!!!Scan failed: {e}")
        return 1

    #hiển thị kết quả
    for result in response.test_results:
        print(f"Test: {result.test_name}")
        print(f"Status: {result.status}")
        print(f"Details: {result.details}")
        print("Evidence:")
        print(json.dumps(result.evidence_json, indent=2, ensure_ascii=False))
        print("-"*40)

    print(f"\nTotal tests: {response.total_tests}")
    
if __name__ == "__main__":
    raise SystemExit(main())
