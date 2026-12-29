// The look of the page: the system's, or always light or dark, as chosen at the top right. Loaded
// in the head, before the page is drawn, so a dark page never flashes light first. The choice is
// kept in this browser.
"use strict";

const THEME_KEY = "formply-sync-theme";
const systemDark = matchMedia("(prefers-color-scheme: dark)");

// "system", "light" or "dark"
function themeChoice() {
  try {
    const kept = localStorage.getItem(THEME_KEY);
    return kept === "light" || kept === "dark" ? kept : "system";
  } catch {
    return "system"; // private mode
  }
}

// sets the look on the page and marks the chosen button (once the buttons are there)
function applyTheme() {
  const choice = themeChoice();
  document.documentElement.dataset.theme = choice === "system" ? (systemDark.matches ? "dark" : "light") : choice;
  for (const b of document.querySelectorAll("#themes button")) {
    const on = b.dataset.theme === choice;
    b.classList.toggle("on", on);
    b.setAttribute("aria-pressed", on);
  }
}

function chooseTheme(choice) {
  try {
    choice === "system" ? localStorage.removeItem(THEME_KEY) : localStorage.setItem(THEME_KEY, choice);
  } catch { /* private mode: the choice holds until the page is left */ }
  applyTheme();
}

systemDark.addEventListener("change", applyTheme);
applyTheme();
