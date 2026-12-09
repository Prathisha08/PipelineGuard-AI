"""
PipelineGuard AI - Database Configuration
Supports SQLite for zero-configuration local usage and PostgreSQL for production deployments.
"""

import os
from pathlib import Path
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker


DATABASE_URL = os.environ.get("DATABASE_URL")
if not DATABASE_URL:
    db_dir = Path.home() / ".pipelineguard"
    db_dir.mkdir(parents=True, exist_ok=True)
    db_path = db_dir / "pipelineguard.db"
    DATABASE_URL = f"sqlite:///{db_path}"

# SQLite requires check_same_thread=False
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}

engine = create_engine(
    DATABASE_URL,
    connect_args=connect_args,
    echo=False,
    future=True,
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
