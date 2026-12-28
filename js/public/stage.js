import { createChip } from "./silicon.js";

const story = document.querySelector("#story");
const stage = story.querySelector(".stage");
const assembly = stage.querySelector(".assembly");
const scenes = [...document.querySelectorAll(".scene")];
const buttons = [...document.querySelectorAll(".chapters button")];
const transport = stage.querySelector(".transport");
const motion = document.querySelector("#motion");
const next = document.querySelector("#next-scene");
const header = document.querySelector("header");
const systemMotion = matchMedia("(prefers-reduced-motion: reduce)");
const small = matchMedia("(max-width:740px), (max-height:570px)");
const clamp = n => Math.min(1, Math.max(0, n));
const smooth = n => clamp(n) ** 2 * (3 - 2 * clamp(n));
let moving = !systemMotion.matches;
let step = 0, manual = 0, frame, x = 0, y = 0, pointerX = 0, pointerY = 0;
const draw = createChip(document.querySelector("#chip"), schedule);

function schedule() {
  frame ??= requestAnimationFrame(render);
}
function go(index) {
  const length = story.offsetHeight - stage.offsetHeight;
  if (length) window.scrollTo({ top: index * length / 2, behavior:"smooth" });
  else {
    manual = index;
    schedule();
  }
}

function render() {
  frame = null;
  const scroll = Math.max(0, window.scrollY);
  const height = stage.offsetHeight;
  const length = story.offsetHeight - height;
  const progress = length ? clamp(scroll / length) * 2 : manual;
  const exit = length ? clamp((scroll - length) / height) : 0;
  const chapter = Math.round(progress);
  const read = clamp(scroll / Math.max(1, document.documentElement.scrollHeight - innerHeight));
  header.style.setProperty("--read", read);
  header.style.setProperty("--spin", `${moving ? read * 540 : 0}deg`);
  if (step !== chapter) {
    step = chapter;
    stage.dataset.step = step;
    scenes.forEach((scene, i) => {
      scene.inert = i !== step;
      buttons[i].setAttribute("aria-pressed", String(i === step));
    });
    next.querySelector("span").textContent = step === 2 ? "Playground" : "Scroll to explore";
  }
  if (scroll > story.offsetHeight) return;
  const a = smooth((progress - .12) / .76);
  const b = smooth((progress - 1.12) / .76);
  stage.querySelector(".flood").style.transform = `translate3d(0,${101 * (1 - a)}%,0)`;
  stage.querySelector(".night").style.transform = `translate3d(0,${101 * (1 - b)}%,0)`;
  const slide = progress - step;
  const copy = scenes[step];
  const fade = smooth((Math.abs(slide) - .12) / .27);
  copy.style.transform = `translate3d(0,${-50 - slide * 72 - exit * 30}%,0) scale(${1 - fade * .09})`;
  copy.style.opacity = 1 - fade;
  const cross = a - b;
  const move = small.matches ? 0 : -84 * cross;
  const zoom = small.matches ? 1 : 1 + .23 * fade;
  assembly.style.transform = `translate3d(${move}%,${exit * 24}%,0) scale(${zoom})`;
  assembly.querySelector(".blueprint").style.transform = `rotate(${(a + b) * 45}deg)`;
  x += (pointerX - x) * .14;
  y += (pointerY - y) * .14;
  draw(progress, x, y, exit);
  if (Math.abs(pointerX - x) + Math.abs(pointerY - y) > .004) schedule();
}

function setMotion(enabled) {
  moving = enabled;
  manual = step;
  x = y = pointerX = pointerY = 0;
  const wasPinned = window.scrollY <= story.offsetHeight - stage.offsetHeight + 1;
  story.classList.toggle("moving", moving);
  document.body.classList.toggle("has-motion", moving);
  if (wasPinned) window.scrollTo({ top: (story.offsetHeight - stage.offsetHeight) * step / 2, behavior:"instant" });
  motion.title = enabled ? "Disable motion" : "Enable motion";
  motion.setAttribute("aria-label", motion.title);
  motion.querySelector("use").setAttribute("href", enabled ? "#pause" : "#play");
  schedule();
}

motion.onclick = () => setMotion(!moving);
systemMotion.onchange = () => setMotion(!systemMotion.matches);
buttons.forEach((button, i) => button.onclick = () => go(i));
next.onclick = () => {
  if (step === 2 || !moving) document.querySelector("#try").scrollIntoView();
  else go(step + 1);
};
stage.onpointermove = e => {
  if (!moving || small.matches || e.pointerType !== "mouse") return;
  pointerX = 2 * e.clientX / innerWidth - 1;
  pointerY = 2 * e.clientY / innerHeight - 1;
  schedule();
};
stage.onpointerleave = () => { pointerX = pointerY = 0; schedule(); };
window.addEventListener("scroll", schedule, { passive:true });
window.addEventListener("resize", schedule);
new ResizeObserver(schedule).observe(document.body);
transport.hidden = false;
setMotion(moving);
