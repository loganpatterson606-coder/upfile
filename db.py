"""Small portable metadata schema; all timestamps are UTC epoch seconds."""
from contextlib import contextmanager
from flask import current_app
from sqlalchemy import (MetaData, Table, Column, String, Integer, Float, Text,
                        create_engine, event)

metadata = MetaData()
bundles = Table('bundles', metadata,
    Column('id', String(24), primary_key=True), Column('manage_hash', Text, nullable=False),
    Column('title', String(200)), Column('note', Text), Column('password_hash', Text),
    Column('expires', Float), Column('download_limit', Integer),
    Column('downloads', Integer, nullable=False, default=0),
    Column('created', Float, nullable=False), Column('active', Integer, default=0),
    Column('deleted', Integer, default=0))
files = Table('files', metadata,
    Column('id', String(24), primary_key=True), Column('bundle_id', String(24), index=True),
    Column('key', String(64), nullable=False), Column('name', Text, nullable=False),
    Column('size', Integer, nullable=False), Column('mime', String(200)))
counters = Table('counters', metadata,
    Column('key', String(150), primary_key=True), Column('count', Integer, default=0),
    Column('reset', Float, nullable=False))
reports = Table('reports', metadata,
    Column('id', String(24), primary_key=True), Column('bundle_id', String(24)),
    Column('reason', Text), Column('created', Float))


def init_db(app):
    url = app.config['DATABASE_URL']
    if url.startswith('postgres://'):
        url = 'postgresql+psycopg://' + url[len('postgres://'):]
    elif url.startswith('postgresql://'):
        url = url.replace('postgresql://', 'postgresql+psycopg://', 1)
    engine = create_engine(url, pool_pre_ping=True,
                           connect_args={'timeout': 30} if url.startswith('sqlite') else {})
    if url.startswith('sqlite'):
        @event.listens_for(engine, 'connect')
        def sqlite_setup(conn, _):
            conn.execute('PRAGMA journal_mode=WAL')
    metadata.create_all(engine)
    app.extensions['db'] = engine


@contextmanager
def transaction():
    with current_app.extensions['db'].begin() as conn:
        yield conn
