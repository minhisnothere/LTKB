from pydantic import BaseModel, Field, HttpUrl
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
        le=1000,
    )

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

    #số kết quả có trạng thái vulnerable
    @property
    def total_tests(self) -> int:
        return sum(
            1 for r in self.test_results if r.status == "vulnerable"
        )