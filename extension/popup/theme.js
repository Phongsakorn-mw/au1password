// Loaded in the head, so the popup never flashes in the wrong colours.
document.documentElement.style.colorScheme = localStorage.getItem("au1_ext_theme") || "";

document.addEventListener("DOMContentLoaded", () => {
  const select = document.getElementById("settingThemeSelect");
  select.value = localStorage.getItem("au1_ext_theme") || "";
  select.addEventListener("change", () => {
    localStorage.setItem("au1_ext_theme", select.value);
    document.documentElement.style.colorScheme = select.value;
  });
});
