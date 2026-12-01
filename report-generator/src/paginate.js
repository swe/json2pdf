'use strict';

const fs = require('fs');
const path = require('path');
const { PDFDocument, PDFName, PDFDict, PDFArray, PDFString, PDFHexString, rgb, StandardFonts } = require('pdf-lib');
const fontkit = require('@pdf-lib/fontkit');

// fontkit cannot subset woff2 and corrupts glyphs when subsetting Inter, so the TTF is embedded whole.
const FOOTER_FONT = path.join(__dirname, '..', 'brand', 'assets', 'fonts', 'Inter-Medium.ttf');
// #475569 on white: contrast ratio 7.6:1 (WCAG AAA for small text)
const FOOTER_COLOR = rgb(0x47 / 255, 0x55 / 255, 0x69 / 255);
const RULE_COLOR = rgb(0xe2 / 255, 0xe8 / 255, 0xf0 / 255);
const MM = 72 / 25.4;

function toRoman(n) {
  const map = [[10, 'x'], [9, 'ix'], [5, 'v'], [4, 'iv'], [1, 'i']];
  let out = '';
  let v = n;
  for (const [value, sym] of map) {
    while (v >= value) { out += sym; v -= value; }
  }
  return out;
}

function nameKey(obj) {
  if (obj instanceof PDFString || obj instanceof PDFHexString) return obj.decodeText();
  if (obj instanceof PDFName) return obj.decodeText();
  return String(obj);
}

function collectNameTree(doc, node, out) {
  if (!node) return;
  const names = node.lookup(PDFName.of('Names'));
  if (names instanceof PDFArray) {
    for (let i = 0; i + 1 < names.size(); i += 2) {
      out.set(nameKey(names.get(i)), names.lookup(i + 1));
    }
  }
  const kids = node.lookup(PDFName.of('Kids'));
  if (kids instanceof PDFArray) {
    for (let i = 0; i < kids.size(); i += 1) collectNameTree(doc, kids.lookup(i, PDFDict), out);
  }
}

/**
 * Map each named destination (HTML anchor id that is the target of an internal
 * link) to its zero-based page index.
 */
async function resolveDestinations(pdfBytes) {
  const doc = await PDFDocument.load(pdfBytes, { updateMetadata: false });
  const pageIndexByRef = new Map(doc.getPages().map((p, i) => [p.ref.toString(), i]));
  const raw = new Map();

  const dests = doc.catalog.lookup(PDFName.of('Dests'));
  if (dests instanceof PDFDict) {
    for (const [key, value] of dests.entries()) raw.set(key.decodeText(), dests.context.lookup(value));
  }
  const names = doc.catalog.lookup(PDFName.of('Names'));
  if (names instanceof PDFDict) {
    collectNameTree(doc, names.lookup(PDFName.of('Dests')), raw);
  }

  const result = new Map();
  for (const [name, dest] of raw) {
    let arr = dest;
    if (arr instanceof PDFDict) arr = arr.lookup(PDFName.of('D'));
    if (!(arr instanceof PDFArray)) continue;
    const pageRef = arr.get(0);
    const idx = pageIndexByRef.get(pageRef.toString());
    if (idx !== undefined) result.set(name, idx);
  }
  return { destinations: result, pageCount: doc.getPageCount() };
}

/**
 * Page labels: cover (index 0) is unlabeled, front matter before bodyStart uses
 * roman numerals, body pages are numbered from 1.
 */
function pageLabel(index, bodyStart) {
  if (index === 0) return '';
  if (index < bodyStart) return toRoman(index);
  return String(index - bodyStart + 1);
}

async function stampFooters(pdfBytes, { bodyStart, footerLabel, info = {} }) {
  const doc = await PDFDocument.load(pdfBytes);
  doc.registerFontkit(fontkit);

  const font = fs.existsSync(FOOTER_FONT)
    ? await doc.embedFont(fs.readFileSync(FOOTER_FONT), { subset: false })
    : await doc.embedFont(StandardFonts.Helvetica);

  const size = 7.5;
  const pages = doc.getPages();
  pages.forEach((page, i) => {
    const label = pageLabel(i, bodyStart);
    if (!label) return;
    const { width } = page.getSize();
    const left = 17 * MM;
    const right = width - 17 * MM;
    const y = 11 * MM;

    page.drawLine({
      start: { x: left, y: y + 4.2 * MM },
      end: { x: right, y: y + 4.2 * MM },
      thickness: 0.5,
      color: RULE_COLOR
    });
    if (footerLabel) {
      page.drawText(footerLabel, { x: left, y, size, font, color: FOOTER_COLOR });
    }
    const labelWidth = font.widthOfTextAtSize(label, size);
    page.drawText(label, { x: right - labelWidth, y, size, font, color: FOOTER_COLOR });
  });

  if (info.title) doc.setTitle(info.title);
  if (info.author) doc.setAuthor(info.author);
  if (info.subject) doc.setSubject(info.subject);
  if (info.keywords) doc.setKeywords(info.keywords);
  doc.setCreator(info.creator || 'Ragnarøk report generator');
  doc.setProducer('Ragnarøk report generator');

  return doc.save();
}

module.exports = { resolveDestinations, stampFooters, pageLabel, toRoman };
