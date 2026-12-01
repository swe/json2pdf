'use strict';

const fs = require('fs');
const path = require('path');

class ReportError extends Error {
  constructor(message, { cause, code } = {}) {
    super(message);
    this.name = 'ReportError';
    this.code = code || 'REPORT_ERROR';
    if (cause) this.cause = cause;
  }
}

function loadJsonFile(inputPath) {
  const resolved = path.resolve(inputPath);

  if (!fs.existsSync(resolved)) {
    throw new ReportError(`Input file not found: "${inputPath}"`, {
      code: 'INPUT_NOT_FOUND'
    });
  }

  let raw;
  try {
    raw = fs.readFileSync(resolved, 'utf8');
  } catch (err) {
    throw new ReportError(`Unable to read input file "${inputPath}".`, {
      cause: err,
      code: 'INPUT_UNREADABLE'
    });
  }

  let data;
  try {
    data = JSON.parse(raw);
  } catch (err) {
    throw new ReportError(
      `Unable to parse JSON file "${inputPath}".\nReason: ${err.message}`,
      { cause: err, code: 'INVALID_JSON' }
    );
  }

  validateStructure(data, inputPath);
  return { data, resolvedPath: resolved };
}

function validateStructure(data, inputPath) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new ReportError(
      `Malformed structure in "${inputPath}": root value must be a JSON object.`,
      { code: 'MALFORMED_STRUCTURE' }
    );
  }

  if (!Object.prototype.hasOwnProperty.call(data, 'findings')) {
    throw new ReportError(
      `Malformed structure in "${inputPath}": missing required "findings" array.`,
      { code: 'MISSING_FINDINGS' }
    );
  }

  if (!Array.isArray(data.findings)) {
    throw new ReportError(
      `Malformed structure in "${inputPath}": "findings" must be an array.`,
      { code: 'MALFORMED_FINDINGS' }
    );
  }

  if (data.frameworks != null && !Array.isArray(data.frameworks)) {
    throw new ReportError(
      `Malformed structure in "${inputPath}": "frameworks" must be an array when present.`,
      { code: 'MALFORMED_FRAMEWORKS' }
    );
  }

  if (data.report != null && (typeof data.report !== 'object' || Array.isArray(data.report))) {
    throw new ReportError(
      `Malformed structure in "${inputPath}": "report" must be an object when present.`,
      { code: 'MALFORMED_REPORT' }
    );
  }

  if (data.summary != null && (typeof data.summary !== 'object' || Array.isArray(data.summary))) {
    throw new ReportError(
      `Malformed structure in "${inputPath}": "summary" must be an object when present.`,
      { code: 'MALFORMED_SUMMARY' }
    );
  }
}

function ensureWritablePath(outputPath) {
  const resolved = path.resolve(outputPath);
  const dir = path.dirname(resolved);

  try {
    fs.mkdirSync(dir, { recursive: true });
  } catch (err) {
    throw new ReportError(`Output directory is not writable: "${dir}".`, {
      cause: err,
      code: 'OUTPUT_NOT_WRITABLE'
    });
  }

  try {
    fs.accessSync(dir, fs.constants.W_OK);
  } catch (err) {
    throw new ReportError(`Output path is not writable: "${resolved}".`, {
      cause: err,
      code: 'OUTPUT_NOT_WRITABLE'
    });
  }

  return resolved;
}

module.exports = {
  ReportError,
  loadJsonFile,
  validateStructure,
  ensureWritablePath
};
