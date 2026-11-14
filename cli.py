"""
CLI cho API Secutiry Scanner
- Nhận tham số từ terminal, gọi Scanner
- Hiển thị kết quả
"""



import argparse #đọc dữ liệu tham số người dùng nhập trên terminal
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

    args = parser.parse_args() #đọc tham số người dùng nhập

    #Pydantic kiểm tra url, loại kiểm thử, giới hạn request
    request_data = {
        "target_url": args.url,
        "auth_token": args.token, 
        "tests_to_run": [
            TestType(test) for test in args.scan
        ],                                   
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
        print("-"*40)

    print(f"\nTotal tests: {response.total_tests}")
    
if __name__ == "__main__":
    raise SystemExit(main())
