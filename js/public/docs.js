import { highlight } from "./highlight.js";

const sidebar = document.querySelector("aside");
const filter = document.querySelector("#filter");
const menu = document.querySelector("#menu");
const links = [...sidebar.querySelectorAll("nav a")];
const sections = links.map(link => document.getElementById(link.hash.slice(1)));
const index = sections.map((section, i) => `${links[i].textContent} ${section.textContent}`.toLowerCase());

function openMenu(open) {
  sidebar.classList.toggle("open", open);
  menu.setAttribute("aria-expanded", String(open));
}

function search() {
  const terms = filter.value.trim().toLowerCase().split(/\s+/);
  links.forEach((link, i) => link.hidden = !terms.every(term => index[i].includes(term)));
  for (const group of sidebar.querySelectorAll("nav div")) group.hidden = !group.querySelector("a:not([hidden])");
  document.querySelector("#empty").hidden = links.some(link => !link.hidden);
}

sidebar.classList.add("js");
filter.parentElement.hidden = false;
filter.oninput = search;
filter.onfocus = () => openMenu(true);
filter.onkeydown = event => {
  if (event.key === "Enter") links.find(link => !link.hidden)?.click();
};
menu.onclick = () => openMenu(!sidebar.classList.contains("open"));
document.addEventListener("click", event => {
  if (event.target.closest("nav a") || !sidebar.contains(event.target)) {
    openMenu(false);
    filter.value = "";
    search();
    filter.blur();
  }
});
document.addEventListener("keydown", event => {
  if (event.key === "Escape") {
    filter.value = "";
    search();
    filter.blur();
    openMenu(false);
  }
  if (event.key === "/" && event.target !== filter && !event.metaKey && !event.ctrlKey && !event.altKey) {
    event.preventDefault();
    filter.focus();
  }
});

for (const figure of document.querySelectorAll("figure")) {
  const code = figure.querySelector("pre");
  const text = code.textContent;
  if (code.hasAttribute("data-code")) code.innerHTML = highlight(text);
  const button = document.createElement("button");
  button.textContent = "Copy";
  button.setAttribute("aria-live", "polite");
  figure.querySelector("figcaption").append(button);
  let timer;
  button.onclick = async () => {
    try {
      await navigator.clipboard.writeText(text);
      button.textContent = "Copied ✓";
    } catch {
      const range = document.createRange();
      range.selectNodeContents(code);
      const selection = getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      button.textContent = "Selected — copy manually";
    }
    clearTimeout(timer);
    timer = setTimeout(() => button.textContent = "Copy", 2300);
  };
}

let active = -1;
function progress() {
  const range = Math.max(1, document.documentElement.scrollHeight - innerHeight);
  document.documentElement.style.setProperty("--read", Math.min(1, Math.max(0, scrollY / range)));
  const threshold = matchMedia("(max-width:740px)").matches ? 155 : 118;
  const current = scrollY >= range - 1 ? sections.length - 1 :
    Math.max(0, sections.findLastIndex(section => section.getBoundingClientRect().top <= threshold));
  if (current === active) return;
  links[active]?.removeAttribute("aria-current");
  active = current;
  const link = links[active];
  link.setAttribute("aria-current", "location");
  if (menu.offsetWidth || filter.value) return;
  if (link.offsetTop < sidebar.scrollTop || link.offsetTop + link.offsetHeight > sidebar.scrollTop + sidebar.clientHeight) {
    sidebar.scrollTop = link.offsetTop - sidebar.clientHeight / 2;
  }
}
window.addEventListener("scroll", progress, { passive:true });
window.addEventListener("resize", progress);
progress();
