import { codeInputError, getCodeInputMaxBytes, isDirectCodeDocument } from 'librechat-data-provider';

describe('shared code input policy', () => {
  const max = getCodeInputMaxBytes();
  it('accepts normal office/web/image files up to the execution cap', () => {
    for (const name of ['book.pdf', 'file.docx', 'data.csv', 'page.html', 'photo.png', 'sheet.xlsx']) {
      expect(codeInputError(name, 42925916, max)).toBeUndefined();
      expect(codeInputError(name, max, max)).toBeUndefined();
    }
  });
  it('rejects scratch, active formats, invalid names and invalid sizes', () => {
    for (const name of ['book.pdf.new', 'script.py', 'sheet.xlsm', 'run.exe', 'file.sh']) {
      expect(codeInputError(name, 64, max)).toBe('CODEAPI_FILE_TYPE_UNSUPPORTED');
    }
    expect(codeInputError('../book.pdf', 64, max)).toBe('CODEAPI_FILE_NAME_INVALID');
    expect(codeInputError('book.pdf', max + 1, max)).toBe('CODEAPI_FILE_INPUT_TOO_LARGE');
    expect(codeInputError('book.pdf', 0, max)).toBe('CODEAPI_FILE_SIZE_INVALID');
    expect(codeInputError('book.pdf', 1.5, max)).toBe('CODEAPI_FILE_SIZE_INVALID');
    expect(codeInputError('book.pdf', '64', max)).toBe('CODEAPI_FILE_SIZE_INVALID');
  });
  it('uses the same configurable ceiling while retaining direct-image routing', () => {
    expect(getCodeInputMaxBytes('1024')).toBe(1024);
    expect(getCodeInputMaxBytes('bad')).toBe(max);
    expect(isDirectCodeDocument('book.pdf', 1025, 1024)).toBe(false);
    expect(isDirectCodeDocument('photo.png', 64, max)).toBe(false);
    expect(isDirectCodeDocument('book.pdf', 64, max)).toBe(true);
  });
});
