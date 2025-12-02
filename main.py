from fastapi import FastAPI, HTTPException
from database import supabase
from auth import hash_password, verify_password, create_access_token, create_refresh_token
from schemas import RegisterRequest, LoginRequest, TokenResponse

app = FastAPI()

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
