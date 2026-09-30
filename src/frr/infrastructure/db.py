from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from frr.core.config import settings


class Base(DeclarativeBase):
    pass


engine = create_engine(settings.database_url, future=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)


def get_session():
    with SessionLocal() as session:
        yield session

