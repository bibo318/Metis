#!/usr/bin/env node
/*
 * Dựng lại bộ ảnh nhận diện Metis (PNG, ICO) từ các tệp SVG nguồn trong docs/brand/.
 *
 * SVG là nguồn gốc: chữ "METIS" và "ΜΗΤΙΣ" đã được chuyển thành đường nét (phông Cinzel và GFS Didot, giấy phép SIL OFL 1.1),
 * nên ảnh hiển thị giống nhau ở mọi nơi, kể cả khi GitHub nhúng SVG qua thẻ <img> (không tải được phông).
 *
 * Cách dùng (cần Playwright và Chromium):
 *   node scripts/render_brand_assets.js            # ghi vào frontend/, docs/brand/ và website/public/
 *   node scripts/render_brand_assets.js --check    # chỉ liệt kê tệp sẽ ghi
 */
'use strict';
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const brand = path.join(root, 'docs', 'brand');
const front = path.join(root, 'frontend');
const site = path.join(root, 'website', 'public');

// [SVG nguồn, tệp đích, rộng, cao, nền trong suốt]
const TARGETS = [
  // Favicon và biểu tượng ứng dụng của giao diện
  ['metis-icon-small.svg', path.join(front, 'favicon-16x16.png'), 16, 16, true],
  ['metis-icon-small.svg', path.join(front, 'favicon-32x32.png'), 32, 32, true],
  ['metis-icon-square.svg', path.join(front, 'apple-touch-icon.png'), 180, 180, false],
  ['metis-icon.svg', path.join(front, 'android-chrome-192x192.png'), 192, 192, true],
  ['metis-icon.svg', path.join(front, 'android-chrome-512x512.png'), 512, 512, true],
  ['metis-icon-square.svg', path.join(front, 'android-chrome-maskable-512x512.png'), 512, 512, false],
  // Ảnh cho tài liệu
  ['metis-banner.svg', path.join(brand, 'metis-banner.png'), 1280, 400, false],
  ['metis-social.svg', path.join(brand, 'metis-social.png'), 1280, 640, false],
  ['metis-logo.svg', path.join(brand, 'metis-logo.png'), 1668, 400, true],
  ['metis-mark.svg', path.join(brand, 'metis-mark.png'), 512, 512, true],
  // Trang giới thiệu (website/): giữ nguyên tên tệp để không phải sửa mã
  ['metis-icon-square.svg', path.join(site, 'apple-touch-icon.png'), 180, 180, false],
  ['metis-social.svg', path.join(site, 'images', 'brand-banner.png'), 1280, 640, false],
  ['metis-icon.svg', path.join(site, 'logos', 'mantis.png'), 128, 128, true],
];

// favicon.ico gồm các ảnh PNG 16, 32 và 48 px dựng từ biến thể đơn giản
const ICO_SIZES = [16, 32, 48];
const ICO_TARGETS = [path.join(front, 'favicon.ico'), path.join(site, 'favicon.ico')];

function buildIco(pngs) {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0); // dành riêng
  header.writeUInt16LE(1, 2); // loại 1 = biểu tượng
  header.writeUInt16LE(pngs.length, 4);
  const entries = [];
  let offset = 6 + 16 * pngs.length;
  for (const { size, data } of pngs) {
    const entry = Buffer.alloc(16);
    entry.writeUInt8(size >= 256 ? 0 : size, 0);
    entry.writeUInt8(size >= 256 ? 0 : size, 1);
    entry.writeUInt8(0, 2); // số màu bảng màu
    entry.writeUInt8(0, 3);
    entry.writeUInt16LE(1, 4); // số mặt phẳng màu
    entry.writeUInt16LE(32, 6); // bit trên điểm ảnh
    entry.writeUInt32LE(data.length, 8);
    entry.writeUInt32LE(offset, 12);
    entries.push(entry);
    offset += data.length;
  }
  return Buffer.concat([header, ...entries, ...pngs.map((p) => p.data)]);
}

async function main() {
  if (process.argv.includes('--check')) {
    for (const [svg, out] of TARGETS) console.log(`${svg} -> ${path.relative(root, out)}`);
    for (const out of ICO_TARGETS) console.log(`metis-icon-small.svg -> ${path.relative(root, out)} (${ICO_SIZES.join(', ')} px)`);
    return;
  }
  const { chromium } = require('playwright');
  const browser = await chromium.launch({ args: ['--no-sandbox'] });
  const render = async (svgName, width, height, transparent) => {
    const svg = fs.readFileSync(path.join(brand, svgName), 'utf8');
    const page = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: 1 });
    await page.setContent(`<!doctype html><meta charset="utf-8"><style>html,body{margin:0;background:transparent}svg{display:block;width:${width}px;height:${height}px}</style>${svg}`);
    const data = await page.screenshot({ omitBackground: transparent, clip: { x: 0, y: 0, width, height } });
    await page.close();
    return data;
  };
  try {
    for (const [svg, out, w, h, transparent] of TARGETS) {
      fs.mkdirSync(path.dirname(out), { recursive: true });
      fs.writeFileSync(out, await render(svg, w, h, transparent));
      console.log(`${path.relative(root, out)}  ${w}x${h}`);
    }
    const pngs = [];
    for (const size of ICO_SIZES) pngs.push({ size, data: await render('metis-icon-small.svg', size, size, true) });
    const ico = buildIco(pngs);
    for (const out of ICO_TARGETS) {
      fs.mkdirSync(path.dirname(out), { recursive: true });
      fs.writeFileSync(out, ico);
      console.log(`${path.relative(root, out)}  ${ICO_SIZES.join('+')} px`);
    }
    // favicon vector: cùng biến thể đơn giản (trình duyệt hiện đại ưu tiên tệp này)
    fs.copyFileSync(path.join(brand, 'metis-icon-small.svg'), path.join(front, 'favicon.svg'));
    console.log('frontend/favicon.svg');
    fs.copyFileSync(path.join(brand, 'metis-mark.svg'), path.join(front, 'metis-mark.svg'));
    console.log('frontend/metis-mark.svg');
  } finally {
    await browser.close();
  }
}

main().catch((err) => { console.error(err); process.exit(1); });
