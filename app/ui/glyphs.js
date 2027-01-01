// The app's own small icons: 16 by 16, drawn with one line.

const DRAWINGS = {
  back: 'M9.8 3.5 5.3 8l4.5 4.5',
  all: 'M8 2 14 5 8 8 2 5Zm-6 6 6 3 6-3M2 11l6 3 6-3',
  bell: 'M4 11V7a4 4 0 0 1 8 0v4l1 1.5H3ZM6.8 14.5h2.4',
  bulb: 'M6.2 11.2C6 9.8 4.2 9 4.2 6.6a3.8 3.8 0 0 1 7.6 0c0 2.4-1.8 3.2-2 4.6ZM6.4 13.8h3.2',
  check: 'M3 8.5 6.5 12 13 4.5',
  clock: 'M8 2.2a5.8 5.8 0 1 0 0 11.6A5.8 5.8 0 0 0 8 2.2ZM8 5v3l2 1.4',
  close: 'm4 4 8 8M12 4l-8 8',
  copy: 'M7 5.5h5A1.5 1.5 0 0 1 13.5 7v5a1.5 1.5 0 0 1-1.5 1.5H7A1.5 1.5 0 0 1 5.5 12V7A1.5 1.5 0 0 1 7 5.5Zm3.5 0V4A1.5 1.5 0 0 0 9 2.5H4A1.5 1.5 0 0 0 2.5 4v5A1.5 1.5 0 0 0 4 10.5h1.5',
  dice: 'M5 2.5h6A2.5 2.5 0 0 1 13.5 5v6a2.5 2.5 0 0 1-2.5 2.5H5A2.5 2.5 0 0 1 2.5 11V5A2.5 2.5 0 0 1 5 2.5Zm.8 3.3v.01m4.4 0v.01M8 8v.01m-2.2 2.2v.01m4.4 0v.01',
  dots: 'M3.5 8v.01M8 8v.01M12.5 8v.01',
  edit: 'M10.5 3 13 5.5 5.5 13H3v-2.5Z',
  expand: 'M9.5 3H13v3.5M13 3 9 7M6.5 13H3V9.5M3 13l4-4',
  download: 'M8 2.5v7m-3-3 3 3 3-3M3 12.8h10',
  file: 'M4 2h5l3.5 3.5V14H4ZM8.8 2v3.7h3.7',
  folder: 'M2 12.5v-9h4l1.5 2H14v7Z',
  globe: 'M8 2.2a5.8 5.8 0 1 0 0 11.6A5.8 5.8 0 0 0 8 2.2ZM2.4 8h11.2M8 2.3c-3 3.4-3 8 0 11.4 3-3.4 3-8 0-11.4',
  guard: 'M8 1.8 13.5 4v4c0 3.2-2.3 5.2-5.5 6.3C4.8 13.2 2.5 11.2 2.5 8V4ZM5.6 7.8l1.8 1.8 3.1-3.3',
  hide: 'M1.5 8S4 3.5 8 3.5 14.5 8 14.5 8 12 12.5 8 12.5 1.5 8 1.5 8Zm1-5.5 11 11',
  key: 'M5.2 4.8a3.2 3.2 0 1 0 0 6.4 3.2 3.2 0 0 0 0-6.4ZM8.4 8H14v2.5M11.4 8v2',
  link: 'M6.5 3.5h-3a1 1 0 0 0-1 1v8a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1v-3m-3-7h4v4m0-4-6 6',
  lock: 'M5 7h6a1.5 1.5 0 0 1 1.5 1.5V12a1.5 1.5 0 0 1-1.5 1.5H5A1.5 1.5 0 0 1 3.5 12V8.5A1.5 1.5 0 0 1 5 7Zm.5 0V5a2.5 2.5 0 0 1 5 0v2',
  moon: 'M13.4 9.4A5.7 5.7 0 1 1 6.6 2.6a4.6 4.6 0 0 0 6.8 6.8Z',
  open: 'M5 7h6a1.5 1.5 0 0 1 1.5 1.5V12a1.5 1.5 0 0 1-1.5 1.5H5A1.5 1.5 0 0 1 3.5 12V8.5A1.5 1.5 0 0 1 5 7Zm.5 0V4.8a2.5 2.5 0 0 1 4.8-.9',
  plus: 'M8 3v10M3 8h10',
  print: 'M4.5 6V2.5h7V6m-7 5.5h-2V7.3A1.3 1.3 0 0 1 3.8 6h8.4a1.3 1.3 0 0 1 1.3 1.3v4.2h-2m-7-2h7v4h-7Z',
  pulse: 'M1.5 8h3l2-5 3 10 2-5h3',
  qr: 'M2.5 2.5h4v4h-4Zm7 0h4v4h-4Zm-7 7h4v4h-4Zm7 0h1.6v1.6M13.5 9.5v4h-4V12',
  renew: 'M13.2 2.8v3.4H9.8m3.4 0A5.6 5.6 0 1 0 13.5 9',
  review: 'M2.5 4.6 3.9 6 6.4 3.2M9 4.6h4.5M2.5 11l1.4 1.4 2.5-2.8M9 11h4.5',
  scan: 'M2.5 5.5v-2a1 1 0 0 1 1-1h2m5 0h2a1 1 0 0 1 1 1v2m0 5v2a1 1 0 0 1-1 1h-2m-5 0h-2a1 1 0 0 1-1-1v-2M4.8 8h6.4',
  search: 'M7 2.5a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9Zm3.3 7.8L14 14',
  shield: 'M8 1.8 13.5 4v4c0 3.2-2.3 5.2-5.5 6.3C4.8 13.2 2.5 11.2 2.5 8V4Z',
  show: 'M1.5 8S4 3.5 8 3.5 14.5 8 14.5 8 12 12.5 8 12.5 1.5 8 1.5 8ZM8 6a2 2 0 1 0 0 4 2 2 0 0 0 0-4Z',
  sliders: 'M2.5 5h5.8m3.4 0h1.8M2.5 11h1.8m3.4 0h5.8M10 3.3a1.7 1.7 0 1 0 0 3.4 1.7 1.7 0 0 0 0-3.4Zm-4 6a1.7 1.7 0 1 0 0 3.4 1.7 1.7 0 0 0 0-3.4Z',
  stop: 'M5.6 2.5h4.8l3.1 3.1v4.8l-3.1 3.1H5.6l-3.1-3.1V5.6ZM5.8 8h4.4',
  terminal: 'M3.8 2.8h8.4a1.6 1.6 0 0 1 1.6 1.6v7.2a1.6 1.6 0 0 1-1.6 1.6H3.8a1.6 1.6 0 0 1-1.6-1.6V4.4a1.6 1.6 0 0 1 1.6-1.6ZM5 6l2 2-2 2m3.5 0H11',
  trash: 'M3 4.5h10m-6.5 0v-2h3v2m-5 0 .6 9h5.8l.6-9',
  warning: 'M8 2.6 14.4 13.4H1.6ZM8 6.8v2.8m0 1.9v.01',
};

const SVG = 'http://www.w3.org/2000/svg';

export function shape(tag, attributes, ...children) {
  const node = document.createElementNS(SVG, tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  node.append(...children);
  return node;
}

export const glyph = (name) => shape('svg', { class: `glyph ${name}`, viewBox: '0 0 16 16', 'aria-hidden': 'true' }, shape('path', { d: DRAWINGS[name] }));

/** The app's icon, for the first screens. */
export const emblem = () => shape('svg', { class: 'emblem', viewBox: '0 0 64 64', 'aria-hidden': 'true' },
  shape('rect', { width: 64, height: 64, rx: 15, fill: '#174540' }),
  shape('path', { d: 'M32 15a9 9 0 0 1 4.6 16.7L39.5 47h-15l2.9-15.3A9 9 0 0 1 32 15Z', fill: '#f5d98c' }));

/** A ring that empties as a one-time code runs out. */
export function ring() {
  const line = shape('circle', { cx: 10, cy: 10, r: 8, pathLength: 1, class: 'left' });
  const node = shape('svg', { class: 'ring', viewBox: '0 0 20 20', 'aria-hidden': 'true' }, shape('circle', { cx: 10, cy: 10, r: 8 }), line);
  return { node, set: (part) => {
    line.style.strokeDashoffset = String(1 - part);
    node.classList.toggle('ending', part < 0.2);
  } };
}
