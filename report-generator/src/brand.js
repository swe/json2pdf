'use strict';

const fs = require('fs');
const path = require('path');
const { ReportError } = require('./parser');
const { sanitizeUrl } = require('./helpers');

const DEFAULT_BRAND_PATH = path.join(__dirname, '..', 'brand', 'brand.json');

const MIME_BY_EXT = {
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp'
};

function toDataUri(absPath) {
  const mime = MIME_BY_EXT[path.extname(absPath).toLowerCase()];
  if (!mime) {
    throw new ReportError(`Unsupported brand asset type: "${absPath}"`, { code: 'BRAND_ASSET' });
  }
  return `data:${mime};base64,${fs.readFileSync(absPath).toString('base64')}`;
}

function loadBrand(brandPath) {
  const resolved = path.resolve(brandPath || DEFAULT_BRAND_PATH);
  if (!fs.existsSync(resolved)) {
    throw new ReportError(`Brand config not found: "${resolved}"`, { code: 'BRAND_NOT_FOUND' });
  }

  let config;
  try {
    config = JSON.parse(fs.readFileSync(resolved, 'utf8'));
  } catch (err) {
    throw new ReportError(`Unable to parse brand config "${resolved}": ${err.message}`, {
      cause: err,
      code: 'BRAND_INVALID'
    });
  }

  const baseDir = path.dirname(resolved);
  const assets = {};
  for (const [key, rel] of Object.entries(config.assets || {})) {
    if (!rel) continue;
    const abs = path.resolve(baseDir, rel);
    if (!fs.existsSync(abs)) {
      throw new ReportError(`Brand asset "${key}" not found: "${abs}"`, { code: 'BRAND_ASSET' });
    }
    assets[key] = toDataUri(abs);
  }

  const contacts = (config.contacts || [])
    .filter((c) => c && c.label && c.value)
    .map((c) => ({
      label: String(c.label),
      value: String(c.value),
      href: c.url && (String(c.url).startsWith('mailto:') ? String(c.url) : sanitizeUrl(c.url))
    }));

  return {
    company: config.company || 'Svalbard Security',
    product: config.product || 'Ragnarøk',
    productTagline: config.productTagline || `${config.product} by ${config.company}`,
    colors: config.colors || {},
    assets,
    contacts,
    confidentialityTemplate: config.confidentiality || '',
    footerLabel: config.footerLabel || ''
  };
}

function confidentialityFor(brand, clientName) {
  return brand.confidentialityTemplate.replace(/\{client\}/g, clientName || 'the recipient organization');
}

module.exports = { loadBrand, confidentialityFor, DEFAULT_BRAND_PATH };
