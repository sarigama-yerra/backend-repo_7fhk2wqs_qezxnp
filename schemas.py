"""
Database Schemas for Library Borrowing Management System

Each Pydantic model represents a MongoDB collection. The collection name is the
lowercase of the class name.
"""
from pydantic import BaseModel, Field
from typing import Optional, Literal
from datetime import datetime

class Officer(BaseModel):
    name: str = Field(..., description="Full name of the officer")
    username: str = Field(..., description="Unique login username")
    password_hash: str = Field(..., description="Hashed password with salt")
    role: Literal["admin", "staff"] = Field("staff", description="Role of the user")
    is_active: bool = Field(True)

class Book(BaseModel):
    book_id: str = Field(..., description="Unique Book ID")
    title: str
    author: str
    publisher: Optional[str] = None
    year: Optional[int] = None

class Student(BaseModel):
    nisn: str = Field(..., description="Student NISN")
    name: str
    gender: Literal["Male", "Female", "Other"]
    class_name: str = Field(..., description="Class/Grade")

class Borrowing(BaseModel):
    borrowing_id: str = Field(..., description="Borrowing transaction ID")
    book_id: str
    student_nisn: str
    borrow_date: datetime
    return_due_date: datetime
    returned_at: Optional[datetime] = None
    daily_fine: int = Field(1000, description="Daily fine in IDR")
    fine_total: Optional[int] = None
