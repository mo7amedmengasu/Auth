from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from database import supabase
from auth import hash_password, verify_password, create_access_token, create_refresh_token, decode_access_token
from schemas import RegisterRequest, LoginRequest, TokenResponse, UsersResponse, UserItem

app = FastAPI()
auth_scheme = HTTPBearer()

# -------------------- REGISTER --------------------
@app.post("/register", response_model=dict)
def register_user(data: RegisterRequest):
    # check if email exists
    existing = supabase.table("users").select("*").eq("email", data.email).execute()
    if existing.data:
        raise HTTPException(status_code=400, detail="Email already exists")

    hashed = hash_password(data.password)

    # insert into supabase
    user = supabase.table("users").insert({
        "email": data.email,
        "password_hash": hashed
    }).execute()

    return {"message": "User registered successfully"}

# -------------------- LOGIN --------------------
@app.post("/login", response_model=TokenResponse)
def login_user(data: LoginRequest):
    # Fetch user
    user = supabase.table("users").select("*").eq("email", data.email).execute()
    if not user.data:
        raise HTTPException(status_code=401, detail="Invalid email or password")

    user = user.data[0]

    # verify password
    if not verify_password(data.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")

    # create tokens
    access_token = create_access_token({"user_id": user["id"]})
    refresh_token = create_refresh_token({"user_id": user["id"]})

    return TokenResponse(access_token=access_token, refresh_token=refresh_token, user_id=str(user["id"]))

# -------------------- LIST USERS (Protected) --------------------
@app.get("/users", response_model=UsersResponse)
def list_users(credentials: HTTPAuthorizationCredentials = Depends(auth_scheme)):
    token = credentials.credentials
    payload = decode_access_token(token)
    if not payload or "user_id" not in payload:
        raise HTTPException(status_code=401, detail="Invalid or missing access token")

    requester_id = str(payload["user_id"])

    # Fetch users
    res = supabase.table("users").select("id,email").execute()
    items = [UserItem(id=str(u["id"]), email=u["email"]) for u in (res.data or [])]

    return UsersResponse(users=items, requester_id=requester_id)
