# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.


# This file provides a command for viewing the original json output associated
# with callables. Almost every design choice made here was to find a balance of
# efficiency. It can make things a bit confusing, so here is a basic
# explanation of the steps involved.
#
# When we are given a list of callables, we first see if LOOKUP_TABLE has
# already been created. If not, we have to generate it.  The parser provides
# a shard number and file offset when parsing each json entry. We create an
# instance of LookupTable, which is primarily a mapping from callables to a list
# of shard nummbers and file offsets.  We write this into a file, saving
# it into LOOKUP_TABLE.  The next time someone runs the command, LOOKUP_TABLE
# will be loaded from disk and re-used.
#
# It still takes a good 10s or so to load and decompress the lookup table from
# ramfs. This is a little annoying. In the short term, likely I will provide an
# 'interactive' version where you can keep feeding callables into the script,
# without having to re-load.  We could make this file much smaller by storing
# the hashes of callables instead of the callables themselves, but that will
# stop us from being able to support things like substring matching.

import json
import logging
import os
import sys
import tempfile
from collections import defaultdict
from functools import partial
from multiprocessing import Pool
from typing import Any, Dict, Iterable, List, NamedTuple, Optional, Tuple, Type

import zstandard
from pygments import highlight
from pygments.formatters import TerminalFormatter
from pygments.lexers import JsonLexer

from .analysis_output import AnalysisOutput
from .pipeline.base_parser import BaseParser

logger: logging.Logger = logging.getLogger("sapp")

DEFAULT_LOOKUP_TABLE_PATH = "json_lookup_table.db"
TABLE_VERSION = 2
MAX_LOOKUP_TABLE_BYTES = 512 * 1024 * 1024
_DECOMPRESS_CHUNK_SIZE = 1024 * 1024


class JSONDiagnosticsException(Exception):
    __slots__ = ["file", "description"]

    def __init__(self, file: str, description: str) -> None:
        self.file = file
        self.description = description


FileID = int
SummaryPosition = Tuple[FileID, int]
LookupEntries = Dict[str, List[SummaryPosition]]
Metadata = Dict[str, Any]


class LookupTable(NamedTuple):
    version: int = TABLE_VERSION
    file_index: Dict[FileID, str] = {}
    entries: LookupEntries = {}

    def to_json(self) -> str:
        return json.dumps((self.version, self.file_index, self.entries))

    @classmethod
    def from_json(cls, value: str) -> "LookupTable":
        version, file_index, entries = json.loads(value)
        # JSON does not allow integers as object keys
        file_index = {int(index): filename for index, filename in file_index.items()}
        return cls(version=version, file_index=file_index, entries=entries)


def _parse_file(
    parser_class: Type[BaseParser], path: str
) -> Tuple[str, Dict[str, List[int]]]:
    parser = parser_class()

    entries = defaultdict(list)
    with open(path) as handle:
        for position in parser.get_json_file_offsets(
            AnalysisOutput.from_handle(handle)
        ):
            entries[position.callable].append(position.offset)

    return (path, dict(entries))


class JSONDiagnostics:
    def __init__(
        self,
        analysis_output: AnalysisOutput,
        parser_class: Type[BaseParser],
        table_path: str = DEFAULT_LOOKUP_TABLE_PATH,
    ) -> None:
        self.analysis_output = analysis_output
        self.lookup_table_path = table_path
        self.lookup_table: Optional[LookupTable] = None
        self.parser_class = parser_class

    def load(self, force_generation: bool = False) -> None:
        self.lookup_table = self._get_lookup_table(force_generation)

    def callables(self) -> Iterable[str]:
        lookup_table = self.lookup_table
        assert lookup_table, "Call load() first"
        return lookup_table.entries.keys()

    def entries(self, search: str, pretty_print: bool = False) -> List[Any]:
        lookup_table = self.lookup_table
        assert lookup_table, "Call load() first"

        parser = self.parser_class()

        # The lookup table is a cache file on disk; only open paths that are
        # part of the current analysis output.
        allowed_paths = {
            os.path.realpath(name) for name in self.analysis_output.file_names()
        }

        entry_locations = {
            c: lookup_table.entries.get(c, []) for c in self.callables() if search in c
        }

        entries: List[Any] = []
        for callable_name, entry_location in entry_locations.items():
            for file_id, offset in entry_location:
                path = lookup_table.file_index.get(file_id)
                if path is None:
                    logger.warning(f"Skipping unknown file id {file_id}")
                    continue
                real_path = os.path.realpath(path)
                if real_path not in allowed_paths:
                    logger.warning(f"Skipping {path}: not part of the analysis output")
                    continue

                errors = parser.get_json_from_file_offset(real_path, offset)
                if errors:
                    if pretty_print:
                        entries.append(
                            highlight(
                                json.dumps({callable_name: errors}, indent=2),
                                JsonLexer(),
                                TerminalFormatter(),
                            )
                        )
                    else:
                        entries.append(errors)
                else:
                    logger.warn(f"No json found at {path, offset}")

        return entries

    def _load_lookup_table(
        self, path: str, max_bytes: int = MAX_LOOKUP_TABLE_BYTES
    ) -> Optional[LookupTable]:
        logger.info(f"Loading lookup table from `{path}`")

        chunks: List[bytes] = []
        total_bytes = 0
        try:
            with open(path, "rb") as fh:
                dctx = zstandard.ZstdDecompressor()
                with dctx.stream_reader(fh) as reader:
                    while True:
                        chunk = reader.read(_DECOMPRESS_CHUNK_SIZE)
                        if not chunk:
                            break
                        total_bytes += len(chunk)
                        if total_bytes > max_bytes:
                            raise JSONDiagnosticsException(
                                path,
                                f"Decompressed lookup table exceeds {max_bytes} bytes",
                            )
                        chunks.append(chunk)
            decompressed = b"".join(chunks)
            table = LookupTable.from_json(decompressed.decode("utf8"))
        except JSONDiagnosticsException:
            raise
        except (
            zstandard.ZstdError,
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValueError,
            TypeError,
        ) as exc:
            raise JSONDiagnosticsException(
                path, f"Failed to load lookup table: {exc}"
            ) from exc

        if table.version != TABLE_VERSION:
            raise JSONDiagnosticsException(
                path, f"Unexpected file version {table.version}"
            )

        # Check cache validity.
        indexed_files = set(table.file_index.values())
        # pyrefly: ignore
        filenames = set(map(os.path.abspath, self.analysis_output.file_names()))
        # pyrefly: ignore [bad-specialization]
        if not filenames.issubset(indexed_files):
            logger.info("Lookup table is invalidated, ignoring it.")
            return None

        return table

    def _save_lookup_table(self, path: str, table: LookupTable) -> None:
        logger.info(f"Writing lookup table to `{path}`")
        compressed = zstandard.compress(table.to_json().encode("utf8"))
        target_dir = os.path.dirname(os.path.abspath(path))
        tmp_name: Optional[str] = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=target_dir,
                prefix=".json_lookup_table.",
                suffix=".tmp",
                delete=False,
            ) as fh:
                tmp_name = fh.name
                fh.write(compressed)
                fh.flush()
            os.replace(tmp_name, path)
            tmp_name = None
        finally:
            if tmp_name is not None and os.path.exists(tmp_name):
                os.unlink(tmp_name)

    def _generate_lookup_table(self) -> LookupTable:
        logger.info("Generating lookup table")
        # pyrefly: ignore
        filenames = list(map(os.path.abspath, self.analysis_output.file_names()))

        table = LookupTable(version=TABLE_VERSION, file_index={}, entries={})

        next_id = 0
        filename_to_id = {}

        with Pool(processes=None) as pool:
            for i, (filename, file_entries) in enumerate(
                pool.imap_unordered(partial(_parse_file, self.parser_class), filenames)
            ):
                if sys.stdout.isatty():
                    sys.stdout.write(
                        f"\rProcessed {i + 1} out of {len(filenames)} files"
                    )

                    sys.stdout.flush()
                if filename not in filename_to_id:
                    filename_to_id[filename] = next_id
                    table.file_index[next_id] = filename
                    next_id += 1
                file_id = filename_to_id[filename]
                for callable_name, offsets in file_entries.items():
                    table.entries.setdefault(callable_name, []).extend(
                        (file_id, offset) for offset in offsets
                    )

        print("")

        return table

    def _get_lookup_table(self, force_generation: bool) -> LookupTable:
        if os.path.exists(self.lookup_table_path) and not force_generation:
            table = self._load_lookup_table(self.lookup_table_path)
            if table is not None:
                return table

        table = self._generate_lookup_table()
        self._save_lookup_table(self.lookup_table_path, table)
        return table
