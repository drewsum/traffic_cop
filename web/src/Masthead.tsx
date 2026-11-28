import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef } from "react";
import { data, type Live } from "./api";

/* The dashboard's masthead, on an amber CRT: a traffic light shows the threat level (green
 * all clear, amber open suspicious findings, red malicious), "TRAFFIC COP" decodes in beside
 * it while headlights stream past in the lanes behind, and the latest requests scroll by
 * under a typed status line. Characters on a canvas, on nas_scanner's engine; the scanlines
 * and vignette are CSS. */

const ROWS = 14;
const LINE = 13; // px per row
const PAD = 6; // px above and below the grid
const FONT = '600 12px ui-monospace, "Cascadia Mono", Consolas, monospace';
const WORD_TOP = 1;
const TAGLINE = 8;
const RULE = 9; // the line between the street and the ticker
const TICKER = ROWS - RULE - 1; // lines of requests shown
const FPS = 30;

const BG = "#140b00";
const DIM = [122, 74, 0]; // #7a4a00
const MID = [255, 176, 0]; // #ffb000
const HI = [255, 226, 168]; // #ffe2a8
const SHADOW = "#3d2400";
// The lamps, top to bottom. Real signal colors: the only things on screen not amber.
const LAMPS: { level: Live["level"]; on: number[]; off: number[] }[] = [
  { level: "malicious", on: [255, 72, 56], off: [70, 18, 12] },
  { level: "suspicious", on: [255, 184, 0], off: [72, 46, 0] },
  { level: "clear", on: [80, 255, 120], off: [14, 60, 26] },
];

function rgba([r, g, b]: number[], a: number) {
  return `rgba(${r},${g},${b},${a})`;
}

const SCRAMBLE = "!<>-_\\/[]{}=+*^?#%01";

// Two letter sets: 5 rows tall, widths vary. The wide one is sheared into italics.
const BIG: Record<string, string[]> = {
  T: ["XXXXX", "..X..", "..X..", "..X..", "..X.."],
  R: ["XXXX.", "X...X", "XXXX.", "X..X.", "X...X"],
  A: [".XXX.", "X...X", "XXXXX", "X...X", "X...X"],
  F: ["XXXXX", "X....", "XXXX.", "X....", "X...."],
  I: ["XXX", ".X.", ".X.", ".X.", "XXX"],
  C: [".XXXX", "X....", "X....", "X....", ".XXXX"],
  O: [".XXX.", "X...X", "X...X", "X...X", ".XXX."],
  P: ["XXXX.", "X...X", "XXXX.", "X....", "X...."],
  " ": ["..", "..", "..", "..", ".."],
};
const SMALL: Record<string, string[]> = {
  T: ["XXX", ".X.", ".X.", ".X.", ".X."],
  R: ["XX.", "X.X", "XX.", "X.X", "X.X"],
  A: [".X.", "X.X", "XXX", "X.X", "X.X"],
  F: ["XXX", "X..", "XX.", "X..", "X.."],
  I: ["X", "X", "X", "X", "X"],
  C: [".XX", "X..", "X..", "X..", ".XX"],
  O: ["XXX", "X.X", "X.X", "X.X", "XXX"],
  P: ["XX.", "X.X", "XX.", "X..", "X.."],
  " ": [".", ".", ".", ".", "."],
};
const WORD = "TRAFFIC COP";

// The signal head: 7 columns by 8 rows, each lamp two rows of a rounded blob.
const HOUSING = ["╭─────╮", "│ ▄█▄ │", "│ ▀█▀ │", "│ ▄█▄ │", "│ ▀█▀ │", "│ ▄█▄ │", "│ ▀█▀ │", "╰──┬──╯"];
const HOUSING_W = 7;

const pick = (chars: string) => chars[Math.floor(Math.random() * chars.length)];

interface Car {
  row: number;
  x: number; // head column, fractional
  speed: number; // columns a second; negative drives left
  len: number;
}

interface Scene {
  width: number;
  cw: number; // px per column
  cols: number;
  word: Int8Array; // per cell: 0 empty, 1 letter, 2 its extruded shadow
  letterRow: Int8Array;
  lockAt: Float32Array; // when each letter cell stops scrambling
  housing: number; // the signal head's first column; -1 when there's no room for it
  cars: Car[];
  lines: string[]; // ticker lines on screen, oldest first
  next: number; // the next request to show
  tickClock: number;
}

function newCar(cols: number, anywhere: boolean): Car {
  const speed = (6 + Math.random() * 22) * (Math.random() < 0.5 ? 1 : -1);
  const len = 2 + Math.floor(Math.random() * 7);
  return {
    row: Math.floor(Math.random() * TAGLINE),
    x: anywhere ? Math.random() * cols : speed > 0 ? -Math.random() * cols * 0.5 : cols + Math.random() * cols * 0.5,
    speed,
    len,
  };
}

function letterWidth(set: Record<string, string[]>, ch: string) {
  return set[ch][0].length;
}

function buildScene(width: number, cw: number): Scene {
  const cols = Math.max(1, Math.floor(width / cw));
  const word = new Int8Array(cols * ROWS);
  const letterRow = new Int8Array(cols * ROWS);
  const lockAt = new Float32Array(cols * ROWS);

  // Pick the biggest wordmark that fits beside the signal head, else a small one alone.
  const layout = (set: Record<string, string[]>, scale: number, gap: number, slant: boolean) => {
    const shear = (r: number) => (slant ? Math.floor(((4 - r) * scale) / 2) : 0);
    const letters = [...WORD].reduce((n, ch) => n + letterWidth(set, ch) * scale, 0);
    return { set, scale, gap, shear, wide: letters + (WORD.length - 1) * gap + shear(0) };
  };
  const options = [layout(BIG, 2, 3, true), layout(BIG, 1, 1, true)];
  let chosen = options.find((o) => o.wide + HOUSING_W + 4 <= cols);
  let housing = -1;
  let x0: number;
  if (chosen) {
    const block = HOUSING_W + 4 + chosen.wide;
    housing = Math.floor((cols - block) / 2);
    x0 = housing + HOUSING_W + 4;
  } else {
    chosen = layout(SMALL, 1, 1, false);
    x0 = Math.floor((cols - chosen.wide) / 2);
  }
  const { set, scale, gap, shear, wide } = chosen;
  let left = x0;
  for (const ch of WORD) {
    set[ch].forEach((line, r) => {
      [...line].forEach((px, k) => {
        if (px !== "X") return;
        for (let sx = 0; sx < scale; sx++) {
          const c = left + k * scale + sx + shear(r);
          if (c < 0 || c >= cols) continue;
          const i = (WORD_TOP + r) * cols + c;
          word[i] = 1;
          letterRow[i] = r;
          lockAt[i] = 0.3 + Math.random() * 0.9 + ((c - x0) / wide) * 0.5;
        }
      });
    });
    left += letterWidth(set, ch) * scale + gap;
  }
  // Extrude down and to the right.
  for (let i = word.length - cols - 2; i >= 0; i--) {
    const j = i + cols + 1;
    if (word[i] === 1 && word[j] === 0 && j % cols !== 0) word[j] = 2;
  }
  const cars = Array.from({ length: Math.ceil(cols / 7) }, () => newCar(cols, true));
  return { width, cw, cols, word, letterRow, lockAt, housing, cars, lines: [], next: 0, tickClock: 0 };
}

function tickerLine(r: Live["recent"][number]): string {
  const time = new Date(r.minute).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
  return `${time}  ${r.ip} [${r.country ?? "??"}] ${r.method} ${r.host}${r.path} ${r.status}`;
}

function tagline(live: Live | undefined): string {
  if (!live) return "> CONNECTING";
  const clock = new Date().toLocaleTimeString([], { hour12: false });
  const level =
    live.level === "malicious"
      ? `${live.open_malicious} MALICIOUS`
      : live.level === "suspicious"
        ? `${live.open_suspicious} SUSPICIOUS`
        : "ALL CLEAR";
  return `> ${level} ▸ ${live.requests_24h.toLocaleString()} REQUESTS IN 24H ▸ ${clock}`;
}

/** One frame at t seconds. Glyphs go on `glyphs` (transparent), which is then laid on the
 * background twice: sharp, and blurred for the glow. */
function draw(
  out: CanvasRenderingContext2D,
  glyphs: CanvasRenderingContext2D,
  s: Scene,
  t: number,
  live: Live | undefined,
) {
  const { cw, cols, word } = s;
  const g = glyphs;
  const at = (ch: string, c: number, r: number, color: string) => {
    g.fillStyle = color;
    g.fillText(ch, c * cw, PAD + r * LINE);
  };
  g.clearRect(0, 0, g.canvas.width, g.canvas.height);
  g.font = FONT;
  g.textBaseline = "top";

  const text = tagline(live);
  const lamp = live ? LAMPS.find((l) => l.level === live.level) : undefined;
  // Without room for the signal head, a single lamp leads the status line.
  const lead = s.housing < 0 ? 2 : 0;
  const typed = Math.max(0, Math.floor((t - 1.6) * 30));
  const shown = text.slice(0, typed) + (Math.floor(t * 2) % 2 ? " " : "█");
  const tx = Math.max(0, Math.floor((cols - text.length - 1 - lead) / 2)) + lead;
  const inHousing = (c: number, r: number) =>
    s.housing >= 0 && r < HOUSING.length && c >= s.housing - 1 && c <= s.housing + HOUSING_W;

  // Headlights streaming along the lanes, behind everything else.
  const free = (c: number, r: number) =>
    word[r * cols + c] === 0 && !inHousing(c, r) && !(r === TAGLINE && c >= tx - 1 - lead && c <= tx + text.length + 1);
  for (const car of s.cars) {
    const head = Math.floor(car.x);
    const dir = car.speed > 0 ? 1 : -1;
    for (let i = 0; i < car.len; i++) {
      const c = head - i * dir;
      if (c < 0 || c >= cols || !free(c, car.row)) continue;
      const color = i === 0 ? rgba(HI, 0.85) : rgba(DIM, Math.max(0.12, 0.7 * (1 - i / car.len)));
      at(i === 0 ? (dir > 0 ? "»" : "«") : i < 2 ? "=" : "-", c, car.row, color);
    }
  }

  // The rule, and the ticker below it.
  for (let c = 0; c < cols; c++) at("─", c, RULE, rgba(DIM, 0.9));
  at(" LIVE ", 2, RULE, rgba(MID, 0.9));
  const lines = s.lines.length ? s.lines : live ? ["no traffic yet"] : [];
  lines.forEach((line, k) => {
    const r = RULE + 1 + (TICKER - lines.length) + k;
    const newest = k === lines.length - 1;
    const alpha = 0.3 + ((k + 1) / lines.length) * 0.5;
    const clipped = line.length > cols - 2 ? line.slice(0, cols - 3) + "…" : line;
    const x = Math.max(1, Math.floor((cols - clipped.length) / 2));
    const status = Number(clipped.slice(-3));
    const hot = status >= 400 && !Number.isNaN(status);
    for (let i = 0; i < clipped.length; i++) {
      if (clipped[i] === " ") continue;
      const isStatus = hot && i >= clipped.length - 3;
      const color = isStatus || (newest && i < 5) ? rgba(HI, newest ? 1 : alpha + 0.2) : rgba(newest ? MID : DIM.map((v, j) => v + (MID[j] - v) * alpha), newest ? 0.95 : Math.min(1, alpha + 0.25));
      at(clipped[i], x + i, r, color);
    }
  });

  // The signal head: lit lamp pulsing, the others dark.
  if (s.housing >= 0) {
    HOUSING.forEach((line, r) => {
      [...line].forEach((ch, k) => {
        if (ch === " ") return;
        const li = r >= 1 && r <= 6 && k >= 2 && k <= 4 ? Math.floor((r - 1) / 2) : -1;
        if (li < 0) {
          at(ch, s.housing + k, r, rgba(DIM, 0.95));
          return;
        }
        const l = LAMPS[li];
        const on = lamp === l;
        const pulse = l.level === "malicious" ? 0.75 + 0.25 * Math.sin(t * 6) : 0.9 + 0.1 * Math.sin(t * 2);
        at(ch, s.housing + k, r, on ? rgba(l.on, pulse) : rgba(l.off, 0.9));
      });
    });
  }

  // The wordmark: shadow, then letters decoding and shimmering.
  for (let i = 0; i < word.length; i++) {
    if (!word[i]) continue;
    const c = i % cols;
    const r = Math.floor(i / cols);
    if (word[i] === 2) {
      if (t >= s.lockAt[i - cols - 1]) at("▒", c, r, SHADOW);
      continue;
    }
    const lock = s.lockAt[i];
    if (t < lock - 0.7) continue;
    if (t < lock) {
      at(pick(SCRAMBLE), c, r, rgba(MID, 0.8));
      continue;
    }
    const ch = Math.sin(c * 0.25 - t * 2.5 + r * 0.6) > 0.92 ? "▓" : "█";
    at(ch, c, r, s.letterRow[i] === 0 ? rgba(HI, 0.95) : rgba(MID, 1));
  }

  // The status line; a threat level other than clear blinks.
  if (lead && lamp) at("●", tx - lead, TAGLINE, rgba(lamp.on, 1));
  const alarm = live && live.level !== "clear";
  const blinkOff = alarm && Math.floor(t * 2.5) % 2 === 0;
  const end = text.indexOf("▸");
  for (let k = 0; k < shown.length; k++) {
    const cursor = k === shown.length - 1 && shown[k] === "█";
    const inAlarm = alarm && k >= 2 && k < end - 1;
    const color = cursor || k === 0 ? rgba(HI, 1) : inAlarm ? rgba(HI, blinkOff ? 0.35 : 1) : rgba(MID, 0.95);
    at(shown[k], tx + k, TAGLINE, color);
  }

  // Composite: background, sharp glyphs, then a blurred copy added for the glow.
  const w = out.canvas.width;
  const h = out.canvas.height;
  const bg = out.createLinearGradient(0, 0, 0, h);
  bg.addColorStop(0, "#1c1000");
  bg.addColorStop(0.6, BG);
  bg.addColorStop(1, "#0a0500");
  out.setTransform(1, 0, 0, 1, 0, 0);
  out.fillStyle = bg;
  out.fillRect(0, 0, w, h);
  out.drawImage(g.canvas, 0, 0);
  out.globalCompositeOperation = "lighter";
  out.globalAlpha = 0.6;
  out.filter = `blur(${Math.round((w / s.width) * 4)}px)`;
  out.drawImage(g.canvas, 0, 0);
  out.filter = "none";
  out.globalAlpha = 1;
  out.globalCompositeOperation = "source-over";
}

function advance(s: Scene, dt: number, live: Live | undefined) {
  for (const car of s.cars) {
    car.x += car.speed * dt;
    if ((car.speed > 0 && car.x - car.len > s.cols) || (car.speed < 0 && car.x + car.len < 0)) {
      Object.assign(car, newCar(s.cols, false));
    }
  }
  // A new request about every 0.9 s, oldest first, round and round.
  const recent = live?.recent ?? [];
  if (!recent.length) return;
  s.tickClock += dt;
  while (s.tickClock > 0.9) {
    s.tickClock -= 0.9;
    const r = recent[recent.length - 1 - (s.next % recent.length)];
    s.next++;
    s.lines.push(tickerLine(r));
    if (s.lines.length > TICKER) s.lines.shift();
  }
}

/** The newest requests, settled on screen (reduced motion, or the first frame). */
function fill(s: Scene, live: Live | undefined) {
  const recent = live?.recent ?? [];
  s.lines = recent.slice(0, TICKER).reverse().map(tickerLine);
  s.next = Math.min(recent.length, TICKER);
}

export function Masthead() {
  const live = useQuery({ queryKey: ["live"], queryFn: data.live, refetchInterval: 30_000 });
  const wrap = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const latest = useRef<Live | undefined>(undefined);
  const refill = useRef<() => void>(() => {});

  useEffect(() => {
    const box = wrap.current;
    const out = canvas.current?.getContext("2d");
    const glyphs = document.createElement("canvas").getContext("2d");
    if (!box || !out || !glyphs) return;
    const still = window.matchMedia("(prefers-reduced-motion: reduce)");
    let scene: Scene | null = null;
    let frame = 0;
    let visible = true;
    let last = 0;
    const start = performance.now();

    const render = (t: number) => {
      if (!scene) return;
      const dpr = window.devicePixelRatio || 1;
      glyphs.setTransform(dpr, 0, 0, dpr, 0, 0);
      draw(out, glyphs, scene, t, latest.current);
    };
    // Reduced motion: one settled frame, after the decode and with the status line typed.
    const renderStill = () => {
      if (scene) fill(scene, latest.current);
      render(8.4); // the status line typed, a threat lit (not mid-blink)
    };
    refill.current = () => {
      if (!scene) return;
      if (still.matches) renderStill();
      else if (!scene.lines.length) fill(scene, latest.current);
    };

    const resize = () => {
      const dpr = window.devicePixelRatio || 1;
      const width = box.clientWidth;
      const height = ROWS * LINE + PAD * 2;
      for (const c of [out.canvas, glyphs.canvas]) {
        c.width = Math.round(width * dpr);
        c.height = Math.round(height * dpr);
      }
      glyphs.font = FONT;
      scene = buildScene(width, glyphs.measureText("M").width);
      fill(scene, latest.current);
      if (still.matches) renderStill();
    };

    const tick = (now: number) => {
      frame = 0;
      if (!visible || still.matches) return;
      frame = requestAnimationFrame(tick);
      if (now - last < 1000 / FPS || !scene) return;
      advance(scene, Math.min(0.1, (now - last) / 1000), latest.current);
      last = now;
      render((now - start) / 1000);
    };
    const play = () => {
      if (still.matches) renderStill();
      else if (visible && !frame) frame = requestAnimationFrame(tick);
    };

    const sized = new ResizeObserver(resize);
    sized.observe(box);
    const seen = new IntersectionObserver(([e]) => {
      visible = e.isIntersecting;
      play();
    });
    seen.observe(box);
    still.addEventListener("change", play);
    resize();
    play();
    return () => {
      cancelAnimationFrame(frame);
      sized.disconnect();
      seen.disconnect();
      still.removeEventListener("change", play);
    };
  }, []);

  useEffect(() => {
    latest.current = live.data;
    refill.current();
  }, [live.data]);

  const d = live.data;
  const label = !d
    ? "Traffic Cop"
    : `Traffic Cop: ${
        d.level === "malicious"
          ? `red light, ${d.open_malicious} malicious findings open`
          : d.level === "suspicious"
            ? `amber light, ${d.open_suspicious} suspicious findings open`
            : "green light, all clear"
      }; ${d.requests_24h.toLocaleString()} requests in the last 24 hours`;
  return (
    <div ref={wrap} className="masthead" role="img" aria-label={label}>
      <canvas ref={canvas} />
    </div>
  );
}
