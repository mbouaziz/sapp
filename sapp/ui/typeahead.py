# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.


from __future__ import annotations

from typing import Final, List

import graphene  # @manual=fbsource//third-party/pypi/graphene-legacy:graphene-legacy
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Issue, IssueInstance, SharedText, SharedTextKind

# Typeahead lists are for autocompletion; cap the rows each resolver reads so
# one GraphQL query cannot materialize an entire table (CWE-400).
TYPEAHEAD_LIMIT: Final[int] = 10_000


class Code(graphene.ObjectType):
    code = graphene.Int()


def all_codes(session: Session) -> List[Code]:
    return [
        Code(code=code)
        for code in session.execute(
            select(Issue.code).distinct().limit(TYPEAHEAD_LIMIT)
        )
        .scalars()
        .all()
    ]


class Path(graphene.ObjectType):
    path = graphene.String()


def all_paths(session: Session) -> List[Path]:
    return [
        Path(path=path)
        for path in session.execute(
            select(SharedText.contents)
            .join(IssueInstance, SharedText.id == IssueInstance.filename_id)
            .distinct()
            .limit(TYPEAHEAD_LIMIT)
        )
        .scalars()
        .all()
    ]


class SourceName(graphene.ObjectType):
    source_name = graphene.String()


def all_source_names(session: Session) -> List[SourceName]:
    return [
        SourceName(source_name=name)
        for name in session.execute(
            select(SharedText.contents)
            .where(SharedText.kind == SharedTextKind.source_detail)
            .distinct()
            .limit(TYPEAHEAD_LIMIT)
        )
        .scalars()
        .all()
    ]


class SourceKind(graphene.ObjectType):
    source_kind = graphene.String()


def all_source_kinds(session: Session) -> List[SourceKind]:
    return [
        SourceKind(source_kind=kind)
        for kind in session.execute(
            select(SharedText.contents)
            .where(SharedText.kind == SharedTextKind.source)
            .distinct()
            .limit(TYPEAHEAD_LIMIT)
        )
        .scalars()
        .all()
    ]


class SinkName(graphene.ObjectType):
    sink_name = graphene.String()


def all_sink_names(session: Session) -> List[SinkName]:
    return [
        SinkName(sink_name=name)
        for name in session.execute(
            select(SharedText.contents)
            .where(SharedText.kind == SharedTextKind.sink_detail)
            .distinct()
            .limit(TYPEAHEAD_LIMIT)
        )
        .scalars()
        .all()
    ]


class SinkKind(graphene.ObjectType):
    sink_kind = graphene.String()


def all_sink_kinds(session: Session) -> List[SinkKind]:
    return [
        SinkKind(sink_kind=kind)
        for kind in session.execute(
            select(SharedText.contents)
            .where(SharedText.kind == SharedTextKind.sink)
            .distinct()
            .limit(TYPEAHEAD_LIMIT)
        )
        .scalars()
        .all()
    ]


class Status(graphene.ObjectType):
    status = graphene.String()


def all_statuses(session: Session) -> List[Status]:
    return [
        Status(status=str(status))
        for status in session.execute(
            select(Issue.status).distinct().limit(TYPEAHEAD_LIMIT)
        )
        .scalars()
        .all()
    ]


class Callable(graphene.ObjectType):
    callable = graphene.String()


def all_callables(session: Session) -> List[Callable]:
    return [
        Callable(callable=callable_name)
        for callable_name in session.execute(
            select(SharedText.contents)
            .join(IssueInstance, SharedText.id == IssueInstance.callable_id)
            .distinct()
            .limit(TYPEAHEAD_LIMIT)
        )
        .scalars()
        .all()
    ]


class Feature(graphene.ObjectType):
    feature = graphene.String()


def all_features(session: Session) -> List[Feature]:
    return [
        Feature(feature=feature)
        for feature in session.execute(
            select(SharedText.contents)
            .where(SharedText.kind == SharedTextKind.feature)
            .distinct()
            .limit(TYPEAHEAD_LIMIT)
        )
        .scalars()
        .all()
    ]
