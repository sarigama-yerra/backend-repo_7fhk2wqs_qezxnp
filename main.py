import os
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any

from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from bson import ObjectId

from database import db, create_document, get_documents

app = FastAPI(title="Library Borrowing Management System API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ------------------------
# Auth Models and Helpers
# ------------------------
class LoginRequest(BaseModel):
    username: str
    password: str

class TokenResponse(BaseModel):
    token: str
    role: str
    name: str

# Very simple token store (in DB collection) with expiry
TOKEN_HEADER = "X-Auth-Token"
TOKEN_EXP_MINUTES = 60 * 8


def now_utc():
    return datetime.now(timezone.utc)


def ensure_indexes():
    db["officer"].create_index("username", unique=True)
    db["book"].create_index("book_id", unique=True)
    db["student"].create_index("nisn", unique=True)
    db["borrowing"].create_index("borrowing_id", unique=True)


ensure_indexes()


def hash_password(plain: str) -> str:
    # lightweight hash to avoid external deps: not for production
    import hashlib, os
    salt = os.getenv("AUTH_SALT", "static_salt")
    return hashlib.sha256(f"{salt}:{plain}".encode()).hexdigest()


def create_token(payload: Dict[str, Any]) -> str:
    import secrets
    token = secrets.token_hex(24)
    db["session"].insert_one({
        "token": token,
        "payload": payload,
        "created_at": now_utc(),
        "expires_at": now_utc().timestamp() + TOKEN_EXP_MINUTES * 60,
    })
    return token


def get_session(token: str) -> Optional[Dict[str, Any]]:
    if not token:
        return None
    sess = db["session"].find_one({"token": token})
    if not sess:
        return None
    if now_utc().timestamp() > sess.get("expires_at", 0):
        db["session"].delete_one({"_id": sess["_id"]})
        return None
    return sess


def auth_required(token: Optional[str] = Header(None, alias=TOKEN_HEADER)):
    sess = get_session(token)
    if not sess:
        raise HTTPException(status_code=401, detail="Unauthorized")
    return sess["payload"]


def role_required(required_roles: List[str]):
    def dep(payload=Depends(auth_required)):
        if payload.get("role") not in required_roles:
            raise HTTPException(status_code=403, detail="Forbidden")
        return payload
    return dep


# ------------------------
# Public endpoints
# ------------------------
@app.get("/")
async def root():
    return {"message": "Library API Running"}


@app.get("/test")
async def test_database():
    try:
        collections = db.list_collection_names()
        return {
            "backend": "✅ Running",
            "database": "✅ Connected & Working",
            "collections": collections,
        }
    except Exception as e:
        return {
            "backend": "✅ Running",
            "database": f"❌ Error: {str(e)[:120]}",
        }


# Seed an initial admin if none exists
@app.post("/seed-admin")
async def seed_admin():
    if db["officer"].count_documents({}) == 0:
        db["officer"].insert_one({
            "name": "Administrator",
            "username": "admin",
            "password_hash": hash_password("admin123"),
            "role": "admin",
            "is_active": True,
            "created_at": now_utc(),
        })
        return {"created": True, "username": "admin", "password": "admin123"}
    return {"created": False}


@app.post("/auth/login", response_model=TokenResponse)
async def login(req: LoginRequest):
    user = db["officer"].find_one({"username": req.username, "is_active": True})
    if not user or user.get("password_hash") != hash_password(req.password):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_token({"id": str(user["_id"]), "role": user["role"], "name": user["name"]})
    return TokenResponse(token=token, role=user["role"], name=user["name"])


@app.post("/auth/logout")
async def logout(token: Optional[str] = Header(None, alias=TOKEN_HEADER)):
    if token:
        db["session"].delete_one({"token": token})
    return {"ok": True}


# ------------------------
# Dashboard Stats
# ------------------------
@app.get("/stats")
async def stats(_: dict = Depends(auth_required)):
    total_books = db["book"].count_documents({})
    total_students = db["student"].count_documents({})
    total_borrowings = db["borrowing"].count_documents({})
    total_returns = db["borrowing"].count_documents({"returned_at": {"$ne": None}})
    return {
        "total_books": total_books,
        "total_students": total_students,
        "total_borrowings": total_borrowings,
        "total_returns": total_returns,
    }


# ------------------------
# Officer Management (Admin only)
# ------------------------
class OfficerCreate(BaseModel):
    name: str
    username: str
    password: str
    role: str

class OfficerUpdate(BaseModel):
    name: Optional[str] = None
    password: Optional[str] = None
    role: Optional[str] = None
    is_active: Optional[bool] = None


@app.get("/officers")
async def list_officers(_: dict = Depends(role_required(["admin"]))):
    officers = list(db["officer"].find({}, {"password_hash": 0}))
    for o in officers:
        o["id"] = str(o.pop("_id"))
    return officers


@app.post("/officers")
async def create_officer(body: OfficerCreate, _: dict = Depends(role_required(["admin"]))):
    if db["officer"].find_one({"username": body.username}):
        raise HTTPException(status_code=400, detail="Username already exists")
    doc = {
        "name": body.name,
        "username": body.username,
        "password_hash": hash_password(body.password),
        "role": body.role,
        "is_active": True,
        "created_at": now_utc(),
        "updated_at": now_utc(),
    }
    res = db["officer"].insert_one(doc)
    return {"id": str(res.inserted_id)}


@app.put("/officers/{officer_id}")
async def update_officer(officer_id: str, body: OfficerUpdate, _: dict = Depends(role_required(["admin"]))):
    updates = {k: v for k, v in body.model_dump().items() if v is not None}
    if "password" in updates:
        updates["password_hash"] = hash_password(updates.pop("password"))
    updates["updated_at"] = now_utc()
    res = db["officer"].update_one({"_id": ObjectId(officer_id)}, {"$set": updates})
    if res.matched_count == 0:
        raise HTTPException(status_code=404, detail="Officer not found")
    return {"ok": True}


@app.delete("/officers/{officer_id}")
async def delete_officer(officer_id: str, _: dict = Depends(role_required(["admin"]))):
    res = db["officer"].delete_one({"_id": ObjectId(officer_id)})
    if res.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Officer not found")
    return {"ok": True}


# ------------------------
# Book Management (Admin & Staff)
# ------------------------
class BookIn(BaseModel):
    book_id: str
    title: str
    author: str
    publisher: Optional[str] = None
    year: Optional[int] = None


@app.get("/books")
async def list_books(_: dict = Depends(role_required(["admin", "staff"]))):
    books = list(db["book"].find({}))
    for b in books:
        b["id"] = str(b.pop("_id"))
    return books


@app.post("/books")
async def create_book(body: BookIn, _: dict = Depends(role_required(["admin", "staff"]))):
    if db["book"].find_one({"book_id": body.book_id}):
        raise HTTPException(status_code=400, detail="Book ID exists")
    doc = {**body.model_dump(), "created_at": now_utc(), "updated_at": now_utc()}
    res = db["book"].insert_one(doc)
    return {"id": str(res.inserted_id)}


@app.put("/books/{book_id}")
async def update_book(book_id: str, body: BookIn, _: dict = Depends(role_required(["admin", "staff"]))):
    res = db["book"].update_one({"book_id": book_id}, {"$set": {**body.model_dump(), "updated_at": now_utc()}})
    if res.matched_count == 0:
        raise HTTPException(status_code=404, detail="Book not found")
    return {"ok": True}


@app.delete("/books/{book_id}")
async def delete_book(book_id: str, _: dict = Depends(role_required(["admin", "staff"]))):
    res = db["book"].delete_one({"book_id": book_id})
    if res.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Book not found")
    return {"ok": True}


# ------------------------
# Student Management (Admin & Staff)
# ------------------------
class StudentIn(BaseModel):
    nisn: str
    name: str
    gender: str
    class_name: str


@app.get("/students")
async def list_students(_: dict = Depends(role_required(["admin", "staff"]))):
    students = list(db["student"].find({}))
    for s in students:
        s["id"] = str(s.pop("_id"))
    return students


@app.post("/students")
async def create_student(body: StudentIn, _: dict = Depends(role_required(["admin", "staff"]))):
    if db["student"].find_one({"nisn": body.nisn}):
        raise HTTPException(status_code=400, detail="NISN exists")
    doc = {**body.model_dump(), "created_at": now_utc(), "updated_at": now_utc()}
    res = db["student"].insert_one(doc)
    return {"id": str(res.inserted_id)}


@app.put("/students/{nisn}")
async def update_student(nisn: str, body: StudentIn, _: dict = Depends(role_required(["admin", "staff"]))):
    res = db["student"].update_one({"nisn": nisn}, {"$set": {**body.model_dump(), "updated_at": now_utc()}})
    if res.matched_count == 0:
        raise HTTPException(status_code=404, detail="Student not found")
    return {"ok": True}


@app.delete("/students/{nisn}")
async def delete_student(nisn: str, _: dict = Depends(role_required(["admin", "staff"]))):
    res = db["student"].delete_one({"nisn": nisn})
    if res.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Student not found")
    return {"ok": True}


# ------------------------
# Borrowing (Admin & Staff)
# ------------------------
class BorrowIn(BaseModel):
    borrowing_id: str
    book_id: str
    student_nisn: str
    borrow_date: datetime
    return_due_date: datetime
    daily_fine: int = 1000


@app.get("/borrowings")
async def list_borrowings(_: dict = Depends(role_required(["admin", "staff"]))):
    items = list(db["borrowing"].find({}))
    for it in items:
        it["id"] = str(it.pop("_id"))
    return items


@app.post("/borrowings")
async def create_borrowing(body: BorrowIn, _: dict = Depends(role_required(["admin", "staff"]))):
    # Ensure book & student exist
    if not db["book"].find_one({"book_id": body.book_id}):
        raise HTTPException(status_code=400, detail="Book not found")
    if not db["student"].find_one({"nisn": body.student_nisn}):
        raise HTTPException(status_code=400, detail="Student not found")
    if db["borrowing"].find_one({"borrowing_id": body.borrowing_id}):
        raise HTTPException(status_code=400, detail="Borrowing ID exists")
    doc = {**body.model_dump(), "created_at": now_utc(), "updated_at": now_utc(), "returned_at": None, "fine_total": None}
    res = db["borrowing"].insert_one(doc)
    return {"id": str(res.inserted_id)}


@app.post("/borrowings/{borrowing_id}/return")
async def return_borrowing(borrowing_id: str, _: dict = Depends(role_required(["admin", "staff"]))):
    item = db["borrowing"].find_one({"borrowing_id": borrowing_id})
    if not item:
        raise HTTPException(status_code=404, detail="Borrowing not found")
    if item.get("returned_at"):
        return {"ok": True, "fine_total": item.get("fine_total", 0)}
    returned_at = now_utc()
    # fine calc: 1000 IDR per day late
    daily = item.get("daily_fine", 1000)
    due = item["return_due_date"]
    if isinstance(due, str):
        due = datetime.fromisoformat(due)
    days_late = max(0, (returned_at - due).days)
    fine_total = days_late * daily
    db["borrowing"].update_one(
        {"_id": item["_id"]},
        {"$set": {"returned_at": returned_at, "fine_total": fine_total, "updated_at": now_utc()}},
    )
    return {"ok": True, "fine_total": fine_total}


@app.delete("/borrowings/{borrowing_id}")
async def delete_borrowing(borrowing_id: str, _: dict = Depends(role_required(["admin", "staff"]))):
    res = db["borrowing"].delete_one({"borrowing_id": borrowing_id})
    if res.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Borrowing not found")
    return {"ok": True}


# ------------------------
# Reports – simple filter and export data sources
# ------------------------
class ReportFilter(BaseModel):
    start: Optional[datetime] = None
    end: Optional[datetime] = None


def date_filter(field: str, rf: ReportFilter) -> Dict[str, Any]:
    if not rf.start and not rf.end:
        return {}
    cond: Dict[str, Any] = {}
    if rf.start:
        cond["$gte"] = rf.start
    if rf.end:
        cond["$lte"] = rf.end
    return {field: cond}


@app.post("/reports/books")
async def report_books(_: dict = Depends(role_required(["admin", "staff"]))):
    # return all books as dataset to be exported on frontend
    items = list(db["book"].find({}))
    for it in items:
        it["id"] = str(it.pop("_id"))
    return items


@app.post("/reports/students")
async def report_students(_: dict = Depends(role_required(["admin", "staff"]))):
    items = list(db["student"].find({}))
    for it in items:
        it["id"] = str(it.pop("_id"))
    return items


@app.post("/reports/borrowings")
async def report_borrowings(filters: ReportFilter, _: dict = Depends(role_required(["admin", "staff"]))):
    q = date_filter("borrow_date", filters)
    items = list(db["borrowing"].find(q))
    for it in items:
        it["id"] = str(it.pop("_id"))
    return items


@app.post("/reports/returns")
async def report_returns(filters: ReportFilter, _: dict = Depends(role_required(["admin", "staff"]))):
    q = {"returned_at": {"$ne": None}}
    q.update(date_filter("returned_at", filters))
    items = list(db["borrowing"].find(q))
    for it in items:
        it["id"] = str(it.pop("_id"))
    return items


if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port)
