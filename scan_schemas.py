from pydantic import BaseModel, Field, HttpUrl
from typing import Any
from config import settings
from enums import TestType, ScanStatus
from test_result_schemas import TestResultCreate

class ScanRequest(BaseModel):
    #url của API được kiểm thử
    target_url: HttpUrl = Field(
        max_length=settings.URL_MAX_LENGTH
    )

    #token cần xác thực, có thể ko cung cấp
    auth_token: str | None = None

    #Ds loại kiểm thử được chọn (phải có ít nhất 1 loại)
    tests_to_run: list[TestType] = Field(min_length=1)

    #giới hạn tổng số request theo cấu hình Scanner, tối thiểu (ge) là 1, tối đa (le) là 1000
    max_requests: int = Field(
        default=settings.DEFAULT_MAX_REQUESTS,
        ge=1,
        le=10000,
    )
    password_check: bool = False
    otp_check: bool = False
    username: str | None = None
    username_field: str = "username"
    success_key: str | None = None
    otp_length: int = Field(default=4, ge=1, le=8)
    otp_max_attempts: int | None = Field(default=None, ge=1, le=10000)
    request_data: dict[str, Any] = Field(default_factory=dict)
    invalid_token_method: str = "GET"
    invalid_token_field: str | None = None
    invalid_token_data: dict[str, Any] = Field(default_factory=dict)
    forged_subject: str | None = None
class ScanResponse(BaseModel):
    #url được kiểm thử
    target_url: str

    #Ds kết quả từ các Scanner
    test_results: list[TestResultCreate] = Field(
        default_factory=list
    )

    #tổng số kết quả kiểm thử đã ghi nhận
    @property
    def total_tests(self) -> int:
        return len(self.test_results)
