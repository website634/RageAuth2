from sqlalchemy import Column, MetaData, String, Table, create_engine, select
from sqlalchemy.orm import Session

from authgate.adapters.repositories import _exact_or_unique_case_insensitive_match


def _lookup(codes, supplied_code):
    engine = create_engine("sqlite://")
    metadata = MetaData()
    records = Table(
        "records",
        metadata,
        Column("code", String, nullable=False),
    )
    metadata.create_all(engine)

    with Session(engine) as session:
        session.execute(records.insert(), [{"code": code} for code in codes])
        session.commit()
        return _exact_or_unique_case_insensitive_match(
            session,
            select(records.c.code),
            records.c.code,
            supplied_code,
        )


def test_license_lookup_accepts_unique_case_insensitive_match_and_whitespace():
    assert _lookup(["31sz-sypm-aixx"], " 31SZ-SYPM-AIXX\r\n") == "31sz-sypm-aixx"


def test_license_lookup_prefers_exact_match_when_case_variants_exist():
    assert _lookup(["russo", "RUSSO"], "RUSSO") == "RUSSO"


def test_license_lookup_rejects_ambiguous_case_insensitive_match():
    assert _lookup(["russo", "RUSSO"], "RuSsO") is None
