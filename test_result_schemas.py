"""
Schema định nghĩa cấu trúc của kết quả scan
"""
from typing import Any
from pydantic import BaseModel, Field
#BaseModel dùng để định nghĩa và ktra cấu trúc dữ liệu
#Field cấu hình giá trị mặc định cho các trường

from enums import ScanStatus, TestType

#Định nghĩa cấu trúc mà Scanner trả về
class TestResultCreate(BaseModel):
    test_name: TestType   #loại kiểm thử: SQLi, Auth
    status: ScanStatus    #trạng thái: vuln, safe, error
    details: str          #mô tả chi tiết kết quả

    #dictionary lưu bằng chứng
    evidence_json: dict[str, Any] = Field(default_factory=dict)   #default_factory=dict tạo dict rỗng cho mỗi instance

    @property
    def is_vulnerable(self) -> bool:
        return self.status == ScanStatus.VULNERABLE