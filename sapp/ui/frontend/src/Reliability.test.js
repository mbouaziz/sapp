/**
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

import {selectLatestRunId} from './index';
import {adjustRange, computeLayout, parseRanges} from './Source';

describe('Frontend reliability helpers', () => {
  test('selectLatestRunId compares run IDs numerically', () => {
    expect(
      selectLatestRunId([
        {node: {run_id: '2'}},
        {node: {run_id: '10'}},
        {node: {run_id: '9'}},
      ]),
    ).toBe(10);
    expect(selectLatestRunId([])).toBe(-1);
    expect(selectLatestRunId(null)).toBe(-1);
  });

  test('adjustRange clamps whitespace-only slices without negative offsets', () => {
    const lines = ['    ', '  foo()  '];
    expect(
      adjustRange({from: {line: 0, ch: 0}, to: {line: 0, ch: 4}}, lines),
    ).toEqual({
      from: {line: 0, ch: 0},
      to: {line: 0, ch: 0},
    });
    expect(
      adjustRange({from: {line: 1, ch: 0}, to: {line: 1, ch: 9}}, lines),
    ).toEqual({
      from: {line: 1, ch: 2},
      to: {line: 1, ch: 7},
    });
  });

  test('parseRanges ignores out-of-bounds and malformed locations', () => {
    const lines = ['first line', 'second line'];
    expect(parseRanges('0|1|5;99|1|5;bad;2|1|6', lines)).toEqual([
      {from: {line: 1, ch: 0}, to: {line: 1, ch: 6}},
    ]);
    expect(parseRanges('', lines)).toEqual([]);
  });

  test('computeLayout guards fold bounds cleanly', () => {
    const lines = Array.from({length: 5}, () => 'line');
    const layout = computeLayout(
      [
        {from: {line: 0, ch: 0}, to: {line: 0, ch: 4}},
        {from: {line: 20, ch: 0}, to: {line: 20, ch: 4}},
      ],
      lines,
    );
    expect(layout.folds).toEqual([]);
  });
});
