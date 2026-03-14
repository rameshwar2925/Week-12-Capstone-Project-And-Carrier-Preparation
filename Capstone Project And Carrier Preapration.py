# TaskFlow API - Full Stack Backend Example
# Technologies: FastAPI, SQLAlchemy, JWT Authentication

from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel
from sqlalchemy import create_engine, Column, Integer, String, ForeignKey
from sqlalchemy.orm import sessionmaker, declarative_base, relationship, Session
import jwt
import datetime
from passlib.context import CryptContext

# ==============================
# CONFIGURATION
# ==============================

SECRET_KEY = "mysecretkey"
ALGORITHM = "HS256"

DATABASE_URL = "sqlite:///./taskflow.db"

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine)

Base = declarative_base()

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

app = FastAPI(title="TaskFlow API")

# ==============================
# DATABASE MODELS
# ==============================

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    username = Column(String, unique=True)
    password = Column(String)

    tasks = relationship("Task", back_populates="owner")


class Task(Base):
    __tablename__ = "tasks"

    id = Column(Integer, primary_key=True)
    title = Column(String)
    description = Column(String)

    user_id = Column(Integer, ForeignKey("users.id"))

    owner = relationship("User", back_populates="tasks")

Base.metadata.create_all(bind=engine)

# ==============================
# SCHEMAS
# ==============================

class UserCreate(BaseModel):
    username: str
    password: str


class Login(BaseModel):
    username: str
    password: str


class TaskCreate(BaseModel):
    title: str
    description: str


# ==============================
# HELPER FUNCTIONS
# ==============================

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def hash_password(password):
    return pwd_context.hash(password)


def verify_password(password, hashed):
    return pwd_context.verify(password, hashed)


def create_token(data: dict):
    data["exp"] = datetime.datetime.utcnow() + datetime.timedelta(hours=2)
    return jwt.encode(data, SECRET_KEY, algorithm=ALGORITHM)


def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload["username"]
    except:
        raise HTTPException(status_code=401, detail="Invalid Token")

    user = db.query(User).filter(User.username == username).first()
    return user


# ==============================
# AUTH ROUTES
# ==============================

@app.post("/register")
def register(user: UserCreate, db: Session = Depends(get_db)):

    existing = db.query(User).filter(User.username == user.username).first()

    if existing:
        raise HTTPException(400, "User already exists")

    new_user = User(
        username=user.username,
        password=hash_password(user.password)
    )

    db.add(new_user)
    db.commit()

    return {"message": "User Registered"}


@app.post("/login")
def login(data: Login, db: Session = Depends(get_db)):

    user = db.query(User).filter(User.username == data.username).first()

    if not user or not verify_password(data.password, user.password):
        raise HTTPException(401, "Invalid credentials")

    token = create_token({"username": user.username})

    return {"access_token": token}


# ==============================
# TASK ROUTES
# ==============================

@app.post("/tasks")
def create_task(
    task: TaskCreate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user)
):

    new_task = Task(
        title=task.title,
        description=task.description,
        user_id=user.id
    )

    db.add(new_task)
    db.commit()

    return {"message": "Task created"}


@app.get("/tasks")
def get_tasks(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user)
):

    tasks = db.query(Task).filter(Task.user_id == user.id).all()

    return tasks


@app.delete("/tasks/{task_id}")
def delete_task(
    task_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user)
):

    task = db.query(Task).filter(Task.id == task_id, Task.user_id == user.id).first()

    if not task:
        raise HTTPException(404, "Task not found")

    db.delete(task)
    db.commit()

    return {"message": "Task deleted"}


# ==============================
# ROOT
# ==============================

@app.get("/")
def home():
    return {"message": "TaskFlow API Running"}