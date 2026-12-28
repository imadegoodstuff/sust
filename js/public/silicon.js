// Orthographic model. Each square die has a cached face, an extruded edge
// and its own angular offset. No WebGL context or external texture downloads.
const TAU = 2 * Math.PI;
const side = 400;
const mark = new Image();
mark.src = "/mark.svg";

function square(ctx, size, radius = 24) {
  ctx.beginPath();
  ctx.roundRect(-size / 2, -size / 2, size, size, radius);
}

function ramp(ctx, x, y, colors) {
  const gradient = ctx.createLinearGradient(-x, -y, x, y);
  colors.forEach((color, i) => gradient.addColorStop(i / (colors.length - 1), color));
  return gradient;
}

const steel = ["#6d6c66", "#ebebe8", "#999993", "#474745", "#e0dfd9", "#fff", "#676762"];
const carbon = ["#080808", "#3f3f3e", "#222221", "#10100e", "#373734", "#1c1b1b", "#080808"];
const copper = ["#ac2300", "#ff6420", "#ff3900", "#ff9a42", "#ff4100", "#fb3300", "#b02200"];
const colors = { steel, carbon, copper };

function screw(ctx, x, y) {
  ctx.save();
  ctx.translate(x, y);
  for (const [r, color] of [[9, "#ffffff55"], [8, "#181815"], [6, ramp(ctx, 4, 5, steel)], [3.4, "#252524"]]) {
    ctx.beginPath();
    ctx.arc(0, 0, r, 0, TAU);
    ctx.fillStyle = color;
    ctx.fill();
  }
  ctx.restore();
}

function surface(kind) {
  const layer = document.createElement("canvas");
  layer.width = layer.height = 960;
  const ctx = layer.getContext("2d");
  ctx.scale(layer.width / side, layer.height / side);
  ctx.translate(200, 200);
  square(ctx, 400);
  ctx.clip();
  const lid = kind === "lid";
  const face = lid ? ["#696a67", "#393937", "#242423", "#171716", "#383835"] : colors[kind];
  ctx.fillStyle = ramp(ctx, 123, 190, face);
  ctx.fill();
  for (const [size, color] of [[399, "#ffffffb0"], [395, "#16161688"], [390, "#ffffff2d"], [359, "#05050570"], [357, "#ffffff38"]]) {
    square(ctx, size, 18);
    ctx.lineWidth = 1;
    ctx.strokeStyle = color;
    ctx.stroke();
  }
  // Machined perimeter, recessed fasteners and contacts.
  for (let edge = 0; edge < 4; edge++) {
    ctx.rotate(Math.PI / 2);
    screw(ctx, 163, 163);
    ctx.fillStyle = lid ? "#ffffff50" : "#f4cca0";
    for (let x = -143; x < 144; x += 4) {
      if (Math.abs(x) > 60 || !lid) ctx.fillRect(x, -190, lid ? 1 : 2.5, x % 16 === 1 ? 7 : 4);
    }
    if (lid) continue;
    for (let i = -19; i <= 19; i++) {
      const x = i * 7;
      ctx.strokeStyle = kind === "copper" ? "#ffecb8ad" : "#ffffff75";
      ctx.beginPath();
      ctx.moveTo(x, -169);
      ctx.lineTo(x, -150 + Math.abs(i) * 2);
      ctx.lineTo(x * .61, -96);
      ctx.lineTo(x * .61, -76);
      ctx.stroke();
      ctx.fillRect(x - 1, -170, 3, 3);
    }
  }
  if (lid) {
    for (let x = -130; x <= 130; x += 6) {
      for (let y = -130; y <= 130; y += 6) {
        if (Math.hypot(x, y) > 115) {
          ctx.fillStyle = "#dededc35";
          ctx.fillRect(x, y, 1.4, 1.4);
        }
      }
    }
    ctx.save();
    ctx.shadowColor = "#ff45008c";
    ctx.shadowBlur = 30;
    if (mark.naturalWidth) ctx.drawImage(mark, -95, -95, 190, 190);
    ctx.restore();
    ctx.fillStyle = "#f8f6ef";
    ctx.font = "bold 14px monospace";
    ctx.fillText("SUST   /   01", -125, 166);
    ctx.font = "11px monospace";
    ctx.fillText("SLH-DSA   •   SHA2-128s", -123, -149);
    for (let x = 45; x < 125; x += 3) ctx.fillRect(x, 150, (x % 5) / 2 + .5, 16);
    ctx.fillStyle = "#ff6323";
    ctx.fillRect(-135, 156, 4, 10);
    ctx.fillRect(103, -159, 23, 8);
  } else {
    square(ctx, 150, 6);
    ctx.fillStyle = kind === "copper" ? "#ffb150" : "#1c1d1c";
    ctx.fill();
    ctx.strokeStyle = "#ffffff80";
    ctx.stroke();
  }
  // Fixed grain avoids flicker during a turn.
  const pixels = ctx.getImageData(0, 0, layer.width, layer.height);
  let seed = 14;
  for (let i = 0; i < pixels.data.length; i += 4) {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    const noise = (seed / 4294967296 - .5) * 21;
    for (let j = 0; j < 3; j++) pixels.data[i + j] += noise;
  }
  ctx.putImageData(pixels, 0, 0);
  return layer;
}

function drawSlice(ctx, face, material, depth, size, angle, tilt, height) {
  const c = Math.cos(angle), s = Math.sin(angle);
  const extent = size * (.44 * (Math.abs(c) + Math.abs(s)) + .06);
  // Project the rounded outline first, then shade the continuous side wall
  // in screen space so its highlights stay fixed relative to the lights.
  const path = new Path2D();
  path.roundRect(-size / 2, -size / 2, size, size, size * .06);
  const project = y => {
    const p = new Path2D();
    p.addPath(path, { a:c, b:s*tilt, c:-s, d:c*tilt, e:0, f:y });
    return p;
  };
  const top = project(height), bottom = project(height + depth);
  const edgeY = height + .44 * size * tilt * (s * Math.sign(c) - c * Math.sign(s));
  const wall = new Path2D();
  wall.moveTo(-extent, 2 * height - edgeY);
  wall.lineTo(extent, edgeY);
  wall.lineTo(extent, edgeY + depth);
  wall.lineTo(-extent, 2 * height - edgeY + depth);
  wall.closePath();
  ctx.fillStyle = ramp(ctx, extent, 0, colors[material]);
  ctx.fill(bottom);
  ctx.lineWidth = 1.2;
  ctx.strokeStyle = material === "copper" ? "#ff9b40" : "#0009";
  ctx.stroke(bottom);
  ctx.fill(wall);
  ctx.fill(top);
  ctx.save();
  ctx.clip(top);
  ctx.transform(c, s * tilt, -s, c * tilt, 0, height);
  ctx.drawImage(face, -size / 2, -size / 2, size, size);
  ctx.restore();
  ctx.lineWidth = 1.1;
  ctx.strokeStyle = material === "copper" ? "#ffdd90" : "#ffffff9c";
  ctx.stroke(top);
}

export function createChip(canvas, redraw) {
  const ctx = canvas.getContext("2d");
  const faces = {};
  mark.decode().then(() => { delete faces.lid; redraw(); }).catch(() => {});
  return (phase, mouseX, mouseY, exit) => {
    const { clientWidth:w, clientHeight:h } = canvas;
    if (!w || !h) return;
    const dpr = Math.min(2, devicePixelRatio, 1650 / Math.max(w, h));
    const W = Math.round(w * dpr), H = Math.round(h * dpr);
    if (canvas.width !== W || canvas.height !== H) {
      canvas.width = W;
      canvas.height = H;
    }
    const open = Math.sin(phase * Math.PI / 2);
    const turn = .57 + phase * Math.PI + mouseX * .14 + exit * .9;
    const tilt = .53 - .22 * open + mouseY * .06 + .12 * Math.sin(phase * Math.PI);
    const gap = 22 + open * 64 - phase * 6;
    const zoom = Math.min(W / 648, H / (650 + open * 114)) * (1 + exit * .55);
    ctx.resetTransform();
    ctx.clearRect(0, 0, W, H);
    ctx.setTransform(zoom, 0, 0, zoom, W / 2, H * .48);
    ctx.save();
    ctx.translate(6, 253 + open * 60);
    ctx.scale(1, .22);
    const shadow = ctx.createRadialGradient(0, 0, 0, 0, 0, 253);
    shadow.addColorStop(0, "#0e090566");
    shadow.addColorStop(1, "#0e090500");
    ctx.fillStyle = shadow;
    ctx.fillRect(-256, -255, 512, 512);
    ctx.restore();
    const stack = [
      ["carbon", "carbon", 25, 399, 60 + gap * 2],
      ["steel", "steel", 7, 387, 51 + gap * 2],
      ["carbon", "carbon", 10, 390, 40 + gap * 2],
      ["copper", "copper", 16, 374, 22 + gap],
      ["copper", "copper", 7, 374, 12],
      ["carbon", "carbon", 14, 398, -5 - gap],
      ["steel", "steel", 6, 396, -12 - gap],
      ["carbon", "carbon", 8, 383, -22 - gap * 2],
      ["lid", "carbon", 33, 400, -57 - gap * 2],
    ];
    for (const [face, material, depth, size, y] of stack) {
      faces[face] ??= surface(face);
      const yaw = turn + (y / 240) * open * .64;
      drawSlice(ctx, faces[face], material, depth, size, yaw, tilt, y);
    }
  };
}
