import base64
import json

from typing import Any
from .base_scanner import BaseScanner
from schemas.test_result_schemas import TestResultCreate
from .payloads import AuthPayloads
from config import settings
from core.enums import (
    ScanStatus,
    TestType,
)

class Auth_scanner():
    
    def scan(self):
        # Thực thi authentication tests
        # Trả về TestResultCreate: kết quả scan và findings
        if self.auth_token:
            jwt_test = self.test_jwt_vulnerabilities()
            if jwt_test["vulnerable"]:
                return self.create_vulnerable_result(
                    details = "JWT vulnerabilities was found.",
                    evidence = jwt_test,
                )
            
        invalid_token_test = self.test_invalid_token()
        if invalid_token_test["vulnerable"]:
            return self.create_vunerable_result(
                details = "Invalid tokens are accepted by endpoint.",
                evidence = invalid_token_test,
            )
        dict_attack = self.dict_attack()
        if dict_attack["vunerable"]:
            return self.create_vunerable_result(
                details = "Found accepted password.",
                evidence = dict_attack,
            )
        brute_force_otp = self.brute_force_otp()
        if brute_force_otp["vunerable"]:
            return self.create_vunerable_result(
                details = "Found accepted otp.",
                evidence = brute_force_otp,
            )

        return TestResultCreate(
            test_name = TestType.AUTH,
            details = "Authentication is properly implemented",
            evidence_json ={
                "invalid_token_test": invalid_token_test,
            },
        )

    

    def test_jwt_vulnerabilities(self):
        # Test chấp nhận không có JWT Signature
        # Test JWT None algorithm
        # Trả về dict[str, Any]: kết quả JWT vulnerability test
        if not self.auth_token or self.auth_token.count(".") !=2:
            return {
                "vulnerable": False,
                "description": "No valid JWT token is provided.",
            }
        
        none_alg_test = self.test_none_alg()
        if none_alg_test["vulnerable"]:
            return none_alg_test

        removing_signature_test = self.test_removing_signature()
        if removing_signature_test["vulnerable"]:
            return removing_signature_test

        return {
            "vulnerable": False,
            "description": "No JWT vulnerabilities was detected.",
        }
        
    def test_invalid_token(self):
        # Test chấp nhận token không hợp lệ
        # Trả về dict[str,Any]: kết quả 
        invalid_tokens = AuthPayloads.invalid_token_format
        accepted_invalid_token = []
        for invalid_token in invalid_tokens:
            try:
                response = self.make_request(
                    "GET",
                    "/",
                    headers = {"Authorization": f"Bearer {invalid_token}"},
                )

                if response.status_code ==200:
                    accepted_invalid_token.append(
                        {
                            "token": invalid_token,
                            "status_code": response.status_code,
                        }
                    )
            except Exception:
                continue
            if accepted_invalid_token:
                return {
                    "vulnerable": True,
                    "accepted_invalid_token": accepted_invalid_token,
                    "count": len(accepted_invalid_token),
                }
            return {
                "vulnerable": False,
                "description": "All invalid tokens are properly rejected.",
                "tokens_tested": len(invalid_token),
            }

    def test_removing_signature(self):
        # Test chấp nhận JWT không có signature
        # Trả về dict[str,Any]: kết quả
        try: 
            header, payload, signature = self.auth_token.split(".")
            malicious_token = f"{header}.{payload}."
            response = self.make_request(
                "GET",
                "/",
                headers = {"Authorization": f"Bearer {malicious_token}"},
            )
            if response.status_code == 200:
                return {
                    "vulnerable": True,
                    "description": "JWT signature is not vertified.",
                }
            return {
                "vulnerable": False,
                "description": "Signature removal is properly rejected.",
            }
        except Exception as e:
            return {
                "vulnerable": False,
                "error": str(e),
                "description": "Error testing signature removal",
            }

    def test_none_alg(self):
        # Kiểm tra JWT none algorithm dẫn đến chấp nhận dùng token không được ký
        # Trả về dict[str,Any]: kết quả
        try:
            header, payload, signature = self.auth_token.split(".")
            none_variants = AuthPayloads.jwt_none_variant()
            for variant in none_variants:
                malicious_header = self.base64url_encode(
                    json.dumps(
                        {
                            "alg": variant,
                            "typ": "JWT"
                        }
                    )
                )

                malicious_token = f"{malicious_header}.{payload}."
                response = self.make_request(
                    "GET",
                    "/",
                    headers = {
                        "Authorization": f"Bearer {malicious_token}"
                    },
                )
                if response.status_code ==200:
                    return {
                        "vulnerable": True,
                        "description": "JWT None Algorithm",
                        "algorithm_variant": variant,
                    }
            return {
                "vulnerable": False,
                "description": "None algorithm is properly rejected", 
            }
        except Exception as e:
            return {
                "vulnerable": False,
                "error": str(e),
                "description": "Error testing none algorithm",
            }
            
    def base64url_decode(self, data: str):
        # Decode base64url-encoded JWT data
        # Trả về dict[str,Any]: decoded JSON data
        padding = 4- (len(data)%4)
        if padding !=4:
            data+='='*padding
        decoded = base64.urlsafe_b64decode(data)
        return json.loads(decoded)   
    def base64url_encode(self, data: str):
        # Encode data to base64url
        # Trả về str: Base64url-encoded string 
        encoded = base64.urlsafe_b64encode(data.encode()).decode()
        encoded = encoded.rstrip('=')
        return encoded
    def dict_attack(self):
        #
        # 
        wordlist = []
        with open ("./passwords.txt","r", encoding="utf-8") as file:
            for line in f:
                wordlist.append(line.strip())
       
        for pwd in wordlist:
            
            try:
                response = self.make_request(
                    "POST",
                    "/",
                    json={
                        "username": self.username,
                        "password": pwd
                    },
                    headers={
                        "Content-Type": "application/json"
                    },
                    timeout=settings.SCANNER_CONNECTION_TIMEOUT
                )
                if self.key in response:
                    return {
                        "vulnerable": True,
                        "description": "Dictionary attack",
                        "password hacked": pwd, 
                    }
                if response.status_code == 429:
                    return {
                            "vulnerable": False,
                            "description": "Too many request", 
                    }
                
                if response.status_code >= 500:
                    return {
                            "vulnerable": False,
                            "description": "Server error", 
                    }
        
            except Exception:
                continue
            return {
                "vulnerable": False,
                "description": "No password found", 
            }
        
    def brute_force_otp(self):
        otps = []
        with open ("./otp{self.otp_length}.txt","r", encoding="utf-8") as file:
                for line in f:
                    otps.append(line.strip())
                for otp in otps:
                     try:
                        response = self.make_request(
                            "POST",
                            "/",
                            json={
                                "otp": otp,
                            
                            },
                            headers={
                                "Content-Type": "application/json"
                            },
                            timeout=settings.SCANNER_CONNECTION_TIMEOUT
                        )
                        if self.otp_key in response:
                            return {
                                "vulnerable": True,
                                "description": "OTP bruteforce successfully",
                                "otp hacked": otp, 
                            }
                        if response.status_code == 429:
                             return {
                                     "vulnerable": False,
                                     "description": "Too many request", 
                             }
                         
                        if response.status_code >= 500:
                             return {
                                     "vulnerable": False,
                                     "description": "Server error", 
                             }
                 
                     except Exception:
                         continue
                     return {
                         "vulnerable": False,
                         "description": "No otp found", 
                     }
    def create_vulnerable_result(self, details: str, evidence: dict[str,Any]):
        # Tổng hợp kết quả 
        return TestResultCreate(
            test_name = TestType.AUTH,
            status = ScanStatus.VUNERABLE,
            details = details,
            evidence_json = evidence,
        )
    
