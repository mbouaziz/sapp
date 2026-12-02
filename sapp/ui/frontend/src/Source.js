/**
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 *
 * @format
 * @flow
 */

import React, {useRef} from 'react';
import {Alert, Button, Tooltip, Typography} from 'antd';
import {EditOutlined, SelectOutlined, LoadingOutlined} from '@ant-design/icons';
import {useQuery, gql} from '@apollo/client';
import {Controlled as CodeMirror} from 'react-codemirror2';
import {Documentation} from './Documentation';

import './Source.css';
require('codemirror/lib/codemirror.css');
require('codemirror/addon/fold/foldcode.js');
require('codemirror/mode/python/python.js');
require('codemirror/mode/clike/clike.js');

const {Text} = Typography;

const ALLOWED_EDITOR_PROTOCOLS = new Set([
  'atom:',
  'cursor:',
  'emacs:',
  'idea:',
  'jetbrains:',
  'mvim:',
  'nuclide:',
  'pycharm:',
  'subl:',
  'txmt:',
  'vscode:',
  'vscode-insiders:',
  'vscodium:',
  'windsurf:',
  'zed:',
]);

export function getSafeEditorLink(link: ?string): ?string {
  if (!link) {
    return null;
  }
  try {
    const parsed = new URL(link);
    if (!ALLOWED_EDITOR_PROTOCOLS.has(parsed.protocol)) {
      return null;
    }
    return parsed.href;
  } catch {
    return null;
  }
}

type Location = $ReadOnly<{
  line: number,
  ch: number,
}>;

type Range = $ReadOnly<{
  from: Location,
  to: Location,
}>;

const modes = {
  py: "text/x-python",
  pyx: "text/x-cython",
  java: "text/x-java",
  kt: "text/x-kotlin",
  c: "text/x-csrc",
  cpp: "text/x-c++src",
  cs: "text/x-csharp",
  m: "text/x-objectivec",
  scala: "text/x-scala",
}

export function adjustRange(
  range: Range,
  lines: $ReadOnlyArray<string>,
): Range {
  // TODO(T78595608): workaround for inaccurate Pysa locations with leading and
  // trailing whitespaces.

  // Assuming all ranges are single line.
  if (range.from.line < 0 || range.from.line >= lines.length) {
    return range;
  }
  const source = lines[range.from.line].slice(range.from.ch, range.to.ch);
  const leadingWhitespace = Math.max(0, source.search(/\S/));
  const trailingWhitespace = source.length - source.trimEnd().length;
  return {
    from: {
      line: range.from.line,
      ch: range.from.ch + leadingWhitespace,
    },
    to: {
      line: range.to.line,
      ch: Math.max(range.from.ch + leadingWhitespace, range.to.ch - trailingWhitespace),
    },
  };
}

export function parseRanges(
  input: ?string,
  lines: $ReadOnlyArray<string>,
): Array<Range> {
  if (input === undefined || input === null || input === '') {
    return [];
  }

  return input
    .split(';')
    .map(segment => {
      const numbers = segment.split('|').map(i => parseInt(i, 10));
      if (numbers.length !== 3 || numbers.some(n => Number.isNaN(n))) {
        return null;
      }
      const line = numbers[0] - 1;
      if (line < 0 || line >= lines.length) {
        return null;
      }
      var begin = numbers[1];
      var end = numbers[2];
      if (end < begin) {
        // TODO(T78595608): remove temporary workaround for Pysa inverting locations.
        [begin, end] = [end, begin];
      }
      // If the highlight is empty and the line is in range, then highlight the whole line
      if (begin === end && end === 1) {
        end = lines[line].length;
      }

      return adjustRange(
        {
          from: {line, ch: Math.max(0, begin - 1)},
          to: {line, ch: Math.max(0, end)},
        },
        lines,
      );
    })
    .filter(Boolean);
}

type Layout = $ReadOnly<{
  totalLines: number,
  folds: Array<{line: number, range: Range}>,
}>;

const linesPerFold = 4;

export function computeLayout(
  ranges: Array<Range>,
  lines: $ReadOnlyArray<string>,
): Layout {
  if (ranges.length === 0) {
    return {totalLines: 10, folds: []};
  }

  var totalLines = Math.max(
    ranges[ranges.length - 1].from.line - ranges[0].from.line + 3,
    10,
  );

  var folds = [];

  const foldingThreshold = 10;
  const padding = 1;

  for (var index = 0; index < ranges.length - 1; index++) {
    const distance = ranges[index + 1].from.line - ranges[index].from.line;
    const foldSize = distance - 2 * padding;
    if (distance > foldingThreshold) {
      const startLine = ranges[index].from.line + padding;
      const endLine = startLine + foldSize;
      if (
        startLine >= 0 &&
        startLine < lines.length &&
        endLine >= 0 &&
        endLine < lines.length
      ) {
        folds.push({
          line: startLine,
          range: {
            from: {
              line: startLine,
              ch: lines[startLine].length,
            },
            to: {
              line: endLine,
              ch: lines[endLine].length,
            },
          },
        });
        totalLines = totalLines - foldSize + linesPerFold;
      }
    }
  }

  return {totalLines, folds};
}

export const SourceQuery = gql`
  query Issue($path: String) {
    file(path: $path) {
      edges {
        node {
          contents
          editor_link
        }
      }
    }
  }
`;

function Source(
  props: $ReadOnly<{|path: string, location: string, titos?: string|}>,
): React$Node {
  var line = null;
  const editorRef = useRef(null);

  const {loading, error, data} = useQuery(SourceQuery, {
    variables: {path: props.path},
  });
  const file = data?.file?.edges?.[0]?.node;

  var content = <div />;
  if (error) {
    content = (
      <Tooltip title={error.toString()}>
        <Alert message={`No file found for ${props.path}`} type="info" />
      </Tooltip>
    );
  } else if (loading) {
    content = (
      <div style={{height: '12em', textAlign: 'center', paddingTop: '5em'}}>
        <Text type="secondary">
          <LoadingOutlined />
          <br />
          Loading {props.path}...
        </Text>
      </div>
    );
  } else if (!file || typeof file.contents !== 'string') {
    content = <Alert message={`No file found for ${props.path}`} type="info" />;
  } else {
    const source = file.contents;
    const lines = source.split('\n');
    const parsedLocation = parseRanges(props.location, lines);
    const range = parsedLocation[0];
    // Potential mismatch between line numbers in bytecode and source in MT issues
    // can break the frontend, display the error message in that scenario
    if (!range) {
      content = (
        <Alert message={`${props.path} cannot be displayed because of mismatch in line numbers in the source code and the issue. This could be caused by inaccuracies in decompiled bytecode (if viewing Mariana Trench results) or by viewing a file which has been edited after it was processed by your static analyzer.`} type="info" />
      );
    } else {
      line = range.from.line;
      const titos = parseRanges(props.titos, lines);
      const fileExtension = props.path.split('.').pop();
      const mode = modes[fileExtension] || modes["py"];

      const ranges = [...titos, range].sort(
        (left, right) => left.from.line - right.from.line,
      );

      const layout = computeLayout(ranges, lines);

      content = (
        <CodeMirror
          value={source}
          options={{lineNumbers: true, readOnly: 'true', mode}}
          editorDidMount={nativeEditor => {
            editorRef.current = nativeEditor;

            nativeEditor.markText(range.from, range.to, {
              className: 'Source-selection',
              attributes: {
                title: Documentation.source.toNextFrame,
              },
            });

            titos.forEach(titoRange => {
              nativeEditor.markText(titoRange.from, titoRange.to, {
                className: 'Source-tito',
                attributes: {
                  title: Documentation.source.tito,
                },
              });
            });

            layout.folds.forEach(fold => {
              nativeEditor.foldCode(fold.line, {
                rangeFinder: _ => fold.range,
                widget: `Hiding ${fold.range.to.line -
                  fold.line} lines. Click to expand...`,
              });
            });
            const textHeight = nativeEditor.defaultTextHeight();
            nativeEditor.setSize(null, layout.totalLines * textHeight);
            const offset = nativeEditor.heightAtLine(
              ranges[ranges.length - 1].from.line - layout.totalLines + 2,
              'local',
            );
            nativeEditor.scrollTo(
              0,
              offset - (linesPerFold + 2) * layout.folds.length * textHeight,
            );
          }}
        />
      );
    }
  }

  const safeEditorLink = getSafeEditorLink(file?.editor_link);

  return (
    <>
      <div class="source-menu">
        <Tooltip title="Open in Editor" placement="bottom">
          <Button
            size="small"
            icon={<EditOutlined />}
            type="text"
            onClick={() => {
              if (safeEditorLink) {
                window.location.assign(safeEditorLink);
              }
            }}
            disabled={loading || error || !safeEditorLink}
          />
        </Tooltip>
        <Tooltip title="Reset Scroll" placement="bottom">
          <Button
            size="small"
            icon={<SelectOutlined />}
            type="text"
            onClick={() =>
              editorRef.current &&
              editorRef.current.scrollIntoView({line: line || 0, ch: 0})
            }
            disabled={loading || error}
          />
        </Tooltip>
      </div>
      <div class="source">{content}</div>
    </>
  );
}

export default Source;
