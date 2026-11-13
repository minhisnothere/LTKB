"""
Cấu hình cho API Security Scanner
"""

from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):

    # Đọc cấu hình từ file .env nếu tồn tại.
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    #THÔNG TIN ỨNG DỤNG
    APP_NAME: str = "API Security Tester"
    VERSION: str = "1.0.0"
    DEBUG: bool = False

    
    #CẤU HÌNH SCANNER
    DEFAULT_MAX_REQUESTS: int = 100 #giới hạn tổng số request dự kiến cho mỗi Scanner

    DEFAULT_TIMEOUT_SECONDS: int = 10 #timeout mặc định (giây)

    DEFAULT_RETRY_COUNT: int = 3 #số lần thử lại khi gặp lỗi

    #GIỚI HẠN TỐC ĐỘ GỬI REQUEST
    SCANNER_RATE_LIMIT_THRESHOLD: int = 100  #ngưỡng requests trong 1 khoảng tgian

    SCANNER_RATE_LIMIT_WINDOW_SECONDS: int = 60 #tgian tính rate

    # Số request đồng thời tối đa
    SCANNER_MAX_CONCURRENT_REQUESTS: int = 50

    # Timeout khi thiết lập kết nối (giây)
    SCANNER_CONNECTION_TIMEOUT: int = 180

    # Timeout khi đọc response (giây).
    SCANNER_READ_TIMEOUT: int = 180

    # Độ dài URL tối đa.
    URL_MAX_LENGTH: int = 2048

    # Độ trễ ngẫu nhiên (mili giây).
    DEFAULT_JITTER_MS: int = 100

    # Thời gian chờ mặc định khi retry (giây).
    DEFAULT_RETRY_WAIT_SECONDS: int = 60

    # Số request dùng để đo thời gian phản hồi cơ sở.
    DEFAULT_BASELINE_SAMPLES: int = 10


# Cache instance Settings để không phải đọc lại
# cấu hình mỗi lần gọi hàm.
@lru_cache
def get_settings() -> Settings:
    return Settings()


# Instance cấu hình dùng chung trong toàn ứng dụng.
settings = get_settings()