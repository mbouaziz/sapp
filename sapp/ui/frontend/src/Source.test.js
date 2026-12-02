/**
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

import {getSafeEditorLink} from './Source';

describe('getSafeEditorLink', () => {
  test('allows known editor protocols', () => {
    expect(getSafeEditorLink('vscode://file/repo/app.py')).toBe(
      'vscode://file/repo/app.py',
    );
    expect(getSafeEditorLink('cursor://file/repo/app.py')).toBe(
      'cursor://file/repo/app.py',
    );
    expect(getSafeEditorLink('pycharm://file/repo/app.py')).toBe(
      'pycharm://file/repo/app.py',
    );
  });

  test('rejects script, web, dangerous, and malformed links', () => {
    expect(getSafeEditorLink('javascript://file/%0aalert(1)')).toBeNull();
    expect(getSafeEditorLink('JAVASCRIPT:alert(1)')).toBeNull();
    expect(getSafeEditorLink('data:text/html,<script>alert(1)</script>')).toBeNull();
    expect(getSafeEditorLink('https://evil.example/file')).toBeNull();
    expect(getSafeEditorLink('http://evil.example/file')).toBeNull();
    expect(getSafeEditorLink('file:///etc/passwd')).toBeNull();
    expect(getSafeEditorLink('ms-msdt:/id')).toBeNull();
    expect(getSafeEditorLink('not a url')).toBeNull();
    expect(getSafeEditorLink(null)).toBeNull();
    expect(getSafeEditorLink(undefined)).toBeNull();
  });
});
