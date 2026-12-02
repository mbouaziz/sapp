/**
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

import {
  clearFilter,
  filterToVariables,
  getExportFilterUrl,
  loadFilter,
  matchOptions,
} from './Filter';

describe('Filter helpers', () => {
  afterEach(() => {
    window.sessionStorage.clear();
  });

  test('matchOptions matches valid patterns and handles invalid/oversized regex safely', () => {
    const options = ['foo_bar', 'baz_qux', 'foo_123'];
    expect(matchOptions(options, '^foo_')).toEqual(['foo_bar', 'foo_123']);
    expect(matchOptions(options, '[invalid')).toEqual([]);
    expect(matchOptions(options, '')).toEqual([]);
    expect(matchOptions(options, 'a'.repeat(513))).toEqual([]);
  });

  test('getExportFilterUrl encodes filter names and rejects dot segments', () => {
    expect(getExportFilterUrl('my filter/1?a=b#c')).toBe(
      '/export_filter/my%20filter%2F1%3Fa%3Db%23c',
    );
    expect(getExportFilterUrl('.')).toBeNull();
    expect(getExportFilterUrl('..')).toBeNull();
    expect(getExportFilterUrl('')).toBeNull();
    expect(getExportFilterUrl(undefined)).toBeNull();
  });

  test('loadFilter recovers gracefully from malformed sessionStorage JSON', () => {
    window.sessionStorage.setItem('filter', '{not-valid-json');
    expect(loadFilter()).toBeNull();
    expect(window.sessionStorage.getItem('filter')).toBeNull();
  });

  test('clearFilter resets to emptyFilter with a single refetch', () => {
    const refetch = jest.fn();
    const setCurrentFilter = jest.fn();
    const expectedEmpty = {features: [{mode: 'all of', features: []}]};
    clearFilter(refetch, setCurrentFilter, {codes: [5001]});
    expect(setCurrentFilter).toHaveBeenCalledTimes(1);
    expect(setCurrentFilter).toHaveBeenCalledWith(expectedEmpty);
    expect(refetch).toHaveBeenCalledTimes(1);
    expect(refetch).toHaveBeenCalledWith(filterToVariables(expectedEmpty));
  });
});
