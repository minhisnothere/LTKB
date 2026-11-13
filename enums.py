from enum import StrEnum #StrEnum: enum có gtri dạng chuỗi

#trạng thái kết quả kiểm thử
class ScanStatus(StrEnum):
    VULNERABLE = "vulnerable" #phát hiện lỗ hổng
    SAFE = "safe"  #không phát hiện lỗ hổng
    ERROR = "error"  #Scanner gặp lỗi

class TestType(StrEnum):
    AUTH = "auth"
    SQLI = "sqli"

    