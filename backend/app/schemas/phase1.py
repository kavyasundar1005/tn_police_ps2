from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=256)


class UserOut(BaseModel):
    id: int
    username: str
    email: str
    full_name: str
    rank: str
    role: str
    is_active: bool
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class CreateUserRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    email: str = Field(..., min_length=5, max_length=255)
    full_name: str = Field(..., min_length=2, max_length=128)
    rank: str = ""
    password: str = Field(..., min_length=10, max_length=256)
    role: str


class ColumnMappingRequest(BaseModel):
    external_complaint_id: str
    crime_category: str = ""
    crime_additional_info: str = ""
    reported_date: str = ""
    suspect_detail_columns: List[str] = Field(default_factory=list)


class UploadPreviewResponse(BaseModel):
    batch_id: int
    original_filename: str
    file_type: str
    file_size: int
    sha256: str
    headers: List[str]
    total_rows: int
    sample_rows: List[Dict[str, Any]]
    suggested_mapping: Dict[str, Any]


class AuditLogOut(BaseModel):
    id: int
    timestamp: datetime
    actor_user_id: Optional[int]
    action: str
    entity_type: str
    entity_id: Optional[str]
    details: Dict[str, Any]
    ip_address: Optional[str]
    prev_hash: str
    entry_hash: str
