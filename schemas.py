from pydantic import BaseModel, Field

class RegisterRequest(BaseModel):
    email: str
    password: str = Field(min_length=8, max_length=256)

class LoginRequest(BaseModel):
    email: str
    password: str

class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    user_id: str

class UserItem(BaseModel):
    id: str
    email: str

class UsersResponse(BaseModel):
    users: list[UserItem]
    requester_id: str
