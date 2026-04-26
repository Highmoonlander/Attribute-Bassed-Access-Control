from __future__ import annotations
import os
from urllib.parse import quote_plus

from sqlalchemy import JSON, Column, String
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import declarative_base, sessionmaker

def get_database_url() -> str:
    explicit = os.getenv("ABAC_DB_URL")
    if explicit:
        return explicit

    user = os.getenv("ABAC_DB_USER", "root")
    password = os.getenv("ABAC_DB_PASSWORD", "")
    host = os.getenv("ABAC_DB_HOST", "127.0.0.1")
    port = os.getenv("ABAC_DB_PORT", "3307")
    database = os.getenv("ABAC_DB_NAME", "abac")
    options = os.getenv("ABAC_DB_OPTIONS", "charset=utf8mb4")

    user_enc = quote_plus(user)
    password_enc = quote_plus(password) if password else ""
    auth = f"{user_enc}:{password_enc}@" if password_enc else f"{user_enc}@"
    return f"mysql+pymysql://{auth}{host}:{port}/{database}?{options}"

Base = declarative_base()


class PolicyGroupSQL(Base):
    __tablename__ = "policy_groups"

    id = Column(String(255), primary_key=True)
    name = Column(String(255), nullable=False)
    rules = Column(JSON, nullable=False, default=list)


class CollectionPolicySQL(Base):
    __tablename__ = "collection_policies"

    collection_name = Column(String(255), primary_key=True)
    policies = Column(JSON, nullable=False, default=list)


def get_engine() -> Engine:
    from sqlalchemy import create_engine

    return create_engine(get_database_url(), echo=False, future=True)


def get_sessionmaker():
    from sqlalchemy.orm import sessionmaker

    return sessionmaker(bind=get_engine(), future=True)


def init_db() -> None:
    engine = get_engine()
    try:
        Base.metadata.create_all(engine)
    except OperationalError as exc:
        raise RuntimeError(
            "Unable to initialize ABAC MySQL database. Check ABAC_DB_URL and MySQL server availability."
        ) from exc
