"""Explicit offline public-profile contract, not an arbitrary platform data parser."""

from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field

from ..core.schema import Entity, Finding
from .imports import ImportValidationError, _json_records, _provenance


class ProfileClaim(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["name", "username", "organization", "email", "phone", "profile", "url"]
    value: str = Field(min_length=1, max_length=2048)
    excerpt: str = Field(min_length=1, max_length=1000)


class PublicProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: Literal["public-profile-v1"]
    profile_url: str = Field(min_length=1, max_length=2048)
    source_url: str = Field(min_length=1, max_length=2048)
    observed_at: str
    collection_basis: str = Field(min_length=8, max_length=500)
    visibility: Literal["public", "subject_provided"]
    claims: list[ProfileClaim] = Field(min_length=1, max_length=30)


def import_profiles(text, context, base, now):
    if context.input_type != "url":
        raise ImportValidationError("Public profile imports require the exact profile URL as the query")
    for raw in _json_records(text):
        record = PublicProfile.model_validate(raw)
        profile = Entity(kind="profile", value=record.profile_url)
        if profile.value != context.query:
            raise ImportValidationError("Profile URL is outside the exact query scope")
        source = Entity(kind="url", value=record.source_url).value
        if not record.observed_at.strip():
            raise ImportValidationError("Public profile claims require an observation timestamp")
        metadata, observed = _provenance(record.model_dump(), base, now)
        if observed > now:
            raise ImportValidationError("Observation timestamp must not be in the future")
        for claim in record.claims:
            target = Entity(kind=claim.type, value=claim.value)
            yield Finding(source="import_public_profile", subject=profile, object=target,
                relation="self_reports_" + claim.type, evidence_url=source, observed_at=observed,
                confidence="tentative", legal_basis=record.collection_basis,
                metadata={**metadata, "schema_version": record.schema_version,
                    "profile_host": urlsplit(profile.value).hostname, "visibility": record.visibility,
                    "excerpt": claim.excerpt, "verification": "not_independently_verified",
                    "evidence_type": "user_supplied_profile_claim"})
